//! Borrow an exact `CPython` bytes allocation as an immutable transport root.
//! The registry never keeps the exporter alive, including after loop shutdown.
use std::collections::BTreeMap;
use std::sync::Mutex;

use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::PyBytes;
use zmux::{Chunk, adapter::WeakChunk};

use super::lock;

static ROOTS: Mutex<BTreeMap<usize, WeakChunk>> = Mutex::new(BTreeMap::new());

struct Owner {
    object: usize,
    bytes: PyBackedBytes,
    capacity: usize,
}

impl zmux::adapter::ChunkOwner for Owner {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn capacity(&self) -> usize {
        self.capacity
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        // The Python reference still prevents address reuse. Another
        // submitter may have replaced the expired weak entry before this
        // destructor acquired the lock. Leave that new identity intact.
        let mut roots = lock(&ROOTS);
        let current = roots.get(&self.object).and_then(WeakChunk::upgrade);
        if current.is_none() {
            roots.remove(&self.object);
        }
        drop(roots);
        // This can be the last reference to a replacement owner.
        drop(current);
    }
}

/// Resolve the entire bytes allocation before admission. A read-only view
/// of a mutable exporter still uses the copy path. Only the exact slice
/// returned here can be handed to the reservation that accepts it.
pub(super) fn from_export(
    source: &Bound<'_, PyAny>,
    start: usize,
    len: usize,
) -> PyResult<Option<Chunk>> {
    let Ok(bytes) = source.cast_exact::<PyBytes>() else {
        return Ok(None);
    };
    let root = bytes.as_bytes();
    let Some(offset) = start.checked_sub(root.as_ptr() as usize) else {
        return Ok(None);
    };
    if offset > root.len() || len > root.len() - offset {
        return Ok(None);
    }
    // Includes the variable-size object header and trailing NUL. Obtain it
    // before locking. The weak index also follows slices held only by Rust.
    let capacity = bytes.call_method0("__sizeof__")?.extract()?;
    let object = bytes.as_ptr() as usize;
    let mut roots = lock(&ROOTS);
    let chunk = if let Some(live) = roots.get(&object).and_then(WeakChunk::upgrade) {
        live
    } else {
        roots.remove(&object);
        let chunk = Chunk::from_owner(Owner {
            object,
            bytes: PyBackedBytes::from(bytes.clone()),
            capacity,
        });
        roots.insert(object, chunk.downgrade());
        chunk
    };
    drop(roots);
    Ok(Some(chunk.slice(offset..offset + len)))
}
