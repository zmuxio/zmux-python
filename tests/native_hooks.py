"""Extra methods on handles in wheels built with test-hooks."""

from __future__ import annotations

from collections.abc import Buffer
from typing import Protocol, cast

import zmux
from zmux import _zmux


class _Revision(Protocol):
    def _test_revision(self) -> _zmux._TestRevision: ...


class _Session(Protocol):
    async def wait_quiescent(self) -> None: ...
    def _test_write_bytes(self) -> tuple[int, int]: ...
    def _test_read_loan_slots(self, slots: int) -> None: ...


class _Send(Protocol):
    def _test_reserve_chunk(self, data: Buffer) -> _zmux._TestChunkGrant: ...


class _Receive(Protocol):
    def _test_fail_read_allocation(self) -> None: ...


class _Batch(Protocol):
    def _commit_prefix(self, n: int) -> int: ...


class _Splice(Protocol):
    def _test_datagram_drops(self) -> tuple[int, int]: ...


class _Prefix(Protocol):
    def _fixture_token(self, unix_seconds: int, *, nonce: bytes) -> bytes: ...


class _Admission(Protocol):
    @staticmethod
    def _fixture_first_message_ticket(
        store: zmux.MemoryPrefixStore, *, unix_seconds: int
    ) -> zmux.Admission: ...


def revision(
    source: zmux.Session | zmux.Listener | zmux.control.SessionControl,
) -> _zmux._TestRevision:
    """Subscribe to commits by a test owner."""
    return cast(_Revision, source)._test_revision()


def session(value: zmux.Session) -> _Session:
    """Access driver and memory instrumentation."""
    return cast(_Session, value)


def send(value: zmux.SendStream) -> _Send:
    """Expose a reservation without committing it."""
    return cast(_Send, value)


def receive(value: zmux.RecvStream) -> _Receive:
    """Expose the allocation failure fixture."""
    return cast(_Receive, value)


def batch(value: _zmux._WriteBatch) -> _Batch:
    """Step a queued write one prefix at a time."""
    return cast(_Batch, value)


def splice(value: zmux.helpers.SpliceControl) -> _Splice:
    """Access drop counters for a splice direction."""
    return cast(_Splice, value)


def prefix(value: zmux.PrefixAuth) -> _Prefix:
    """Access deterministic presentation for conformance tests."""
    return cast(_Prefix, value)


admission = cast(_Admission, zmux.Admission)
