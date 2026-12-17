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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_pool_roundtrip_clears_length_but_keeps_capacity() {
        let pool = PacketPool::new();
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(b"payload");
        pool.give_one(buf);
        let batches = pool.take_batch(4);
        assert_eq!(batches.len(), 1);
        assert!(batches[0].is_empty());
        assert!(batches[0].capacity() >= 4096);
    }

    #[test]
    fn shared_packet_returns_buffer_after_last_reference() {
        let pool = Arc::new(PacketPool::new());
        let mut buf = Vec::with_capacity(2048);
        buf.extend_from_slice(b"gro-buffer");
        let shared = Arc::new(SharedPacket::new(buf, pool.clone()));
        let clone = shared.clone();
        assert_eq!(shared.as_slice(), b"gro-buffer");
        drop(shared);
        assert!(pool.take_batch(8).is_empty());
        drop(clone);
        let recycled = pool.take_batch(8);
        assert_eq!(recycled.len(), 1);
        assert!(recycled[0].is_empty());
        assert!(recycled[0].capacity() >= 2048);
    }
}
