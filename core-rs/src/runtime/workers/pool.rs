//! Shared recycled packet buffers for reader -> shard -> writer paths.

use std::sync::{Arc, Mutex};

const MAX_FREE_BUFFERS: usize = 2048;

pub(super) struct PacketPool {
    free: Mutex<Vec<Vec<u8>>>,
}

impl PacketPool {
    pub(super) fn new() -> Self {
        Self {
            free: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn take_batch(&self, max: usize) -> Vec<Vec<u8>> {
        if max == 0 {
            return Vec::new();
        }
        let mut guard = match self.free.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let n = guard.len().min(max);
        let start = guard.len() - n;
        guard.split_off(start)
    }

    pub(super) fn give_one(&self, mut buf: Vec<u8>) {
        buf.clear();
        let mut guard = match self.free.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() < MAX_FREE_BUFFERS {
            guard.push(buf);
        }
    }

    pub(super) fn give_batch(&self, mut batch: Vec<Vec<u8>>) {
        if batch.is_empty() {
            return;
        }
        for buf in &mut batch {
            buf.clear();
        }
        let mut guard = match self.free.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let room = MAX_FREE_BUFFERS.saturating_sub(guard.len());
        let take = room.min(batch.len());
        if take > 0 {
            guard.extend(batch.drain(..take));
        }
    }
}

/// Shared packet backing buffer (e.g. one UDP GRO super-packet split into
/// several WireGuard datagrams). Returned to the pool when the last reference
/// is dropped.
pub(super) struct SharedPacket {
    data: Vec<u8>,
    pool: Arc<PacketPool>,
}

impl SharedPacket {
    pub(super) fn new(data: Vec<u8>, pool: Arc<PacketPool>) -> Self {
        Self { data, pool }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for SharedPacket {
    fn drop(&mut self) {
        let data = std::mem::take(&mut self.data);
        self.pool.give_one(data);
    }
}
