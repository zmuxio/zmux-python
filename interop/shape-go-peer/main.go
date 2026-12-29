// Command shape-go-peer is the Go side of tests/test_shaping_interop.py, with
// the contract of tests/shape_peer.py:
//
//	shape-go-peer server        listens on 127.0.0.1:0, prints "LISTEN addr"
//	shape-go-peer client ADDR   opens 8 streams, each echoed back
//
// SHAPE_DEF names a shaping definition (JSON) applied to the session's
// outbound pipes. At the end each side prints
// "STATS extra_bytes=.. clamped=.. faults=.." and "OK"; a
// shaped side fails unless it added wire bytes and recorded no fault.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"time"

	zmux "github.com/zmuxio/zmux-go"
	"github.com/zmuxio/zmux-go/shaping/machine"
)

const streams = 8

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}

func payload(i int) []byte {
	b := make([]byte, 200_000+i*7919)
	rand.New(rand.NewSource(int64(i))).Read(b)
	return b
}

func shape(c *zmux.Conn) {
	p := os.Getenv("SHAPE_DEF")
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		die("%v", err)
	}
	f, err := machine.ParseCandidate(b, nil, machine.SizeLimits{})
	if err != nil {
		die("def: %v", err)
	}
	if err := c.Shaping().SetShaper(f.Compile(machine.Options{}).Policy()); err != nil {
		die("set shaper: %v", err)
	}
}

func report(c *zmux.Conn) {
	st := c.Shaping().Stats()
	overhead := c.Shaping().Readings().Accounts["ongoing"].ConsumedBytes
	fmt.Printf("STATS extra_bytes=%d clamped=%d faults=%d\n", overhead, st.Clamped, st.Faults)
	if os.Getenv("SHAPE_DEF") != "" && (overhead == 0 || st.Faults != 0) {
		die("not shaped")
	}
}

func server(ctx context.Context) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		die("%v", err)
	}
	fmt.Println("LISTEN", ln.Addr())
	nc, err := ln.Accept()
	if err != nil {
		die("%v", err)
	}
	c, err := zmux.Start(ctx, zmux.NetPipe(nc), zmux.RoleServer, &zmux.Config{})
	if err != nil {
		die("%v", err)
	}
	shape(c)
	var wg sync.WaitGroup
	for range streams {
		s, err := c.AcceptBi(ctx)
		if err != nil {
			die("accept: %v", err)
		}
		wg.Go(func() {
			b, err := io.ReadAll(s)
			if err != nil {
				die("read: %v", err)
			}
			if _, err := s.Write(b); err != nil {
				die("write: %v", err)
			}
			if err := s.Close(); err != nil {
				die("close stream: %v", err)
			}
		})
	}
	wg.Wait()
	<-c.Done()
	report(c)
	fmt.Println("OK")
}

func client(ctx context.Context, addr string) {
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		die("%v", err)
	}
	c, err := zmux.Start(ctx, zmux.NetPipe(nc), zmux.RoleClient, &zmux.Config{})
	if err != nil {
		die("%v", err)
	}
	shape(c)
	var wg sync.WaitGroup
	for i := range streams {
		wg.Go(func() {
			s, err := c.OpenBi(ctx)
			if err != nil {
				die("open: %v", err)
			}
			p := payload(i)
			go func() {
				if _, err := s.Write(p); err != nil {
					die("write: %v", err)
				}
				if err := s.Close(); err != nil {
					die("close stream: %v", err)
				}
			}()
			b, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(b, p) {
				die("stream %d: %v, %d of %d bytes", i, err, len(b), len(p))
			}
		})
	}
	wg.Wait()
	if err := c.Close(); err != nil {
		die("close session: %v", err)
	}
	<-c.Done()
	report(c)
	fmt.Println("OK")
}

func main() {
	time.AfterFunc(60*time.Second, func() { die("deadline") })
	ctx := context.Background()
	switch {
	case len(os.Args) == 2 && os.Args[1] == "server":
		server(ctx)
	case len(os.Args) == 3 && os.Args[1] == "client":
		client(ctx, os.Args[2])
	default:
		die("usage: shape-go-peer server | client ADDR")
	}
}
