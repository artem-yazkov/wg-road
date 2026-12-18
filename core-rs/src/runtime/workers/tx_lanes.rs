//! TX fast path: TUN reader prepares transport headers and nonces, while
//! transport encryption runs in parallel batches before ordered UDP send.

use super::super::io::{OutPacket, SendBatchScratch, TX_HEADROOM};
use super::fast_crypto::{Batch, BatchPool};
use super::pool::PacketPool;
use super::shard::AnalyticsInput;
use super::tuning;
use super::ShardTask;
use crate::constants::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME_MS};
use crate::crypto::{aead_encrypt_in_place, Key32};
use crate::engine::SessionEpoch;
use crate::messages::MSG_TRANSPORT_DATA;
use crate::tcp::{AnalyticsShard, TcpPacket};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone)]
pub(super) struct TxSession {
    pub(super) epoch: Arc<SessionEpoch>,
    pub(super) endpoint: SocketAddr,
}

pub(super) struct TxSnapshot {
    pub(super) sessions: HashMap<usize, TxSession>,
}

pub(super) struct TxItem {
    pub(super) peer_global: usize,
    /// Buffer with plaintext at `start..start + len`, with at least 16 bytes
    /// of headroom before it for the WireGuard transport header and enough
    /// spare capacity after it for padding + authentication tag.
    pub(super) packet: Vec<u8>,
    pub(super) start: usize,
    pub(super) len: usize,
}

pub(super) struct TxScratch {
    outgoing: Vec<(SocketAddr, OutPacket)>,
    fallback: Vec<Vec<Vec<u8>>>,
    events: Vec<(usize, usize, u64, u64)>,
    parsed_tcp: Vec<Vec<(usize, TcpPacket)>>,
    send_scratch: SendBatchScratch,
}

impl TxScratch {
    pub(super) fn new(shards: usize, analytics_shards: usize) -> Self {
        Self {
            outgoing: Vec::with_capacity(256),
            fallback: (0..shards).map(|_| Vec::new()).collect(),
            events: Vec::new(),
            parsed_tcp: (0..analytics_shards).map(|_| Vec::new()).collect(),
            send_scratch: SendBatchScratch::default(),
        }
    }

    fn clear_completion(&mut self) {
        self.outgoing.clear();
        self.events.clear();
        for bucket in &mut self.parsed_tcp {
            bucket.clear();
        }
    }
}

pub(super) struct TxEncryptJob {
    peer_global: usize,
    endpoint: SocketAddr,
    key: Arc<Zeroizing<Key32>>,
    counter: u64,
    buf: Vec<u8>,
    header_start: usize,
    body_start: usize,
    encrypt_end: usize,
    plaintext_len: usize,
    parse_tcp: bool,
    tos: u8,
}

pub(super) struct TxEncryptResult {
    peer_global: usize,
    endpoint: SocketAddr,
    plaintext_len: usize,
    tcp: Option<TcpPacket>,
    packet: Option<OutPacket>,
    recycle: Option<Vec<u8>>,
}

pub(super) type TxCryptoBatch = Batch<TxEncryptResult>;
pub(super) type TxCryptoPool = BatchPool<TxEncryptJob, TxEncryptResult>;

fn execute_tx_job(mut job: TxEncryptJob) -> TxEncryptResult {
    let tcp = if job.parse_tcp && job.plaintext_len > 0 {
        crate::tcp::parse_tcp(&job.buf[job.body_start..job.body_start + job.plaintext_len])
    } else {
        None
    };
    match aead_encrypt_in_place(
        &job.key,
        job.counter,
        &mut job.buf[job.body_start..job.encrypt_end],
        &[],
    ) {
        Ok(tag) => {
            job.buf.extend_from_slice(&tag);
            let out_len = 16 + (job.encrypt_end - job.body_start) + 16;
            TxEncryptResult {
                peer_global: job.peer_global,
                endpoint: job.endpoint,
                plaintext_len: job.plaintext_len,
                tcp,
                packet: Some(OutPacket::new_with_tos(
                    job.buf,
                    job.header_start,
                    out_len,
                    job.tos,
                )),
                recycle: None,
            }
        }
        Err(_) => TxEncryptResult {
            peer_global: job.peer_global,
            endpoint: job.endpoint,
            plaintext_len: job.plaintext_len,
            tcp: None,
            packet: None,
            recycle: Some(job.buf),
        },
    }
}

pub(super) fn spawn_crypto_pool(
    workers: usize,
    stop: Arc<std::sync::atomic::AtomicBool>,
    panicked: Arc<std::sync::atomic::AtomicBool>,
    ready: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> io::Result<(Arc<TxCryptoPool>, Vec<JoinHandle<()>>)> {
    let count = tuning::tx_crypto_threads(workers);
    let (pool, handles) = BatchPool::spawn(
        "wg-tx-crypto",
        count,
        tuning::fast_crypto_min_batch(),
        execute_tx_job,
        stop,
        panicked,
        ready,
    )?;
    Ok((Arc::new(pool), handles))
}

pub(super) struct TxContext {
    snapshot: Arc<RwLock<Arc<TxSnapshot>>>,
    packet_pool: Arc<PacketPool>,
    udp_socket: Arc<RwLock<Arc<UdpSocket>>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    analytics_txs: Vec<SyncSender<(u64, AnalyticsInput)>>,
    analytics_sinks: Vec<Arc<Mutex<AnalyticsShard>>>,
    queue_drops: Arc<AtomicU64>,
    start: Instant,
    tcp_analytics: bool,
    workers: usize,
    analytics_shards: usize,
    crypto: Arc<TxCryptoPool>,
}

impl TxContext {
    pub(super) fn scratch(&self) -> TxScratch {
        TxScratch::new(self.workers, self.analytics_shards)
    }

    fn fallback_packet(
        &self,
        scratch: &mut TxScratch,
        peer: usize,
        buf: Vec<u8>,
        start: usize,
        len: usize,
    ) {
        if let Some(bucket) = scratch.fallback.get_mut(peer % self.workers) {
            bucket.push(buf[start..start + len].to_vec());
        } else {
            self.queue_drops.fetch_add(1, Ordering::Relaxed);
        }
        self.packet_pool.give_one(buf);
    }

    /// Prepare transport headers and reserve nonces sequentially, then submit
    /// encryption jobs to the fast crypto pool.
    pub(super) fn prepare_batch(
        &self,
        items: Vec<TxItem>,
        scratch: &mut TxScratch,
    ) -> Option<TxCryptoBatch> {
        if items.is_empty() {
            return None;
        }
        let snap = match self.snapshot.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        };
        let now_ms = self.start.elapsed().as_millis() as u64;
        let mut jobs = Vec::with_capacity(items.len());
        let mut last_peer = usize::MAX;
        let mut last_session: Option<&TxSession> = None;
        for item in items {
            let peer = item.peer_global;
            if peer != last_peer {
                last_peer = peer;
                last_session = snap.sessions.get(&peer);
            }
            let plaintext_len = item.len;
            let body_start = item.start;
            let body_end = body_start + plaintext_len;
            if body_start < TX_HEADROOM || item.packet.len() < body_end {
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
                self.packet_pool.give_one(item.packet);
                continue;
            }
            let Some(session) = last_session else {
                self.fallback_packet(scratch, peer, item.packet, body_start, plaintext_len);
                continue;
            };
            let epoch = &session.epoch;
            if !epoch.confirmed.load(Ordering::Relaxed)
                || now_ms.saturating_sub(epoch.created_ms) >= REJECT_AFTER_TIME_MS
            {
                self.fallback_packet(scratch, peer, item.packet, body_start, plaintext_len);
                continue;
            }
            let counter = epoch.send_counter.fetch_add(1, Ordering::Relaxed);
            if counter >= REJECT_AFTER_MESSAGES {
                self.packet_pool.give_one(item.packet);
                continue;
            }
            if plaintext_len > 65535 - 32 {
                self.packet_pool.give_one(item.packet);
                continue;
            }
            let tos = crate::engine::ip_ecn(&item.packet[body_start..body_end]);
            let pad_len = (16 - (plaintext_len % 16)) % 16;
            let padded_len = plaintext_len + pad_len;
            if padded_len + 32 > 65535 {
                self.packet_pool.give_one(item.packet);
                continue;
            }
            let mut buf = item.packet;
            let plain_end = body_start + plaintext_len;
            if buf.len() < plain_end + pad_len {
                buf.resize(plain_end + pad_len, 0);
            } else {
                buf.truncate(plain_end + pad_len);
            }
            if pad_len > 0 {
                buf[plain_end..plain_end + pad_len].fill(0);
            }
            let header_start = body_start - 16;
            buf[header_start] = MSG_TRANSPORT_DATA;
            buf[header_start + 1..header_start + 4].fill(0);
            buf[header_start + 4..header_start + 8]
                .copy_from_slice(&epoch.remote_index.to_le_bytes());
            buf[header_start + 8..header_start + 16].copy_from_slice(&counter.to_le_bytes());
            let encrypt_end = plain_end + pad_len;
            jobs.push(TxEncryptJob {
                peer_global: peer,
                endpoint: session.endpoint,
                key: epoch.send_key.clone(),
                counter,
                buf,
                header_start,
                body_start,
                encrypt_end,
                plaintext_len,
                parse_tcp: self.tcp_analytics,
                tos,
            });
        }
        self.flush_fallback(scratch);
        self.crypto.submit(jobs)
    }

    /// Collect encrypted packets in original order and send them.
    pub(super) fn complete_batch(&self, batch: TxCryptoBatch, scratch: &mut TxScratch) {
        scratch.clear_completion();
        let results = batch.finish();
        for result in results {
            if let Some(packet) = result.packet {
                let shard = result.peer_global % self.workers;
                scratch.outgoing.push((result.endpoint, packet));
                if let Some(entry) = scratch
                    .events
                    .iter_mut()
                    .find(|e| e.0 == result.peer_global && e.1 == shard)
                {
                    entry.2 += 1;
                    entry.3 += result.plaintext_len as u64;
                } else {
                    scratch.events.push((
                        result.peer_global,
                        shard,
                        1,
                        result.plaintext_len as u64,
                    ));
                }
                if let Some(tcp) = result.tcp {
                    if self.analytics_shards > 0 {
                        if let Some(bucket) = scratch
                            .parsed_tcp
                            .get_mut(result.peer_global % self.analytics_shards)
                        {
                            bucket.push((result.peer_global, tcp));
                        }
                    }
                }
            } else {
                if let Some(buf) = result.recycle {
                    self.packet_pool.give_one(buf);
                }
                self.queue_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.flush(scratch);
    }

    #[cfg(test)]
    pub(super) fn process_batch(&self, items: Vec<TxItem>, scratch: &mut TxScratch) {
        if items.is_empty() {
            return;
        }
        match self.prepare_batch(items, scratch) {
            Some(batch) => self.complete_batch(batch, scratch),
            None => self.flush(scratch),
        }
    }

    fn flush_fallback(&self, scratch: &mut TxScratch) {
        for (shard, packets) in scratch.fallback.iter_mut().enumerate() {
            if packets.is_empty() {
                continue;
            }
            let packets = std::mem::take(packets);
            let dropped = packets.len() as u64;
            if let Some(tx) = self.shard_senders.get(shard) {
                if tx
                    .try_send(ShardTask::TunBatch {
                        packets,
                        recycle: None,
                    })
                    .is_err()
                {
                    self.queue_drops.fetch_add(dropped, Ordering::Relaxed);
                }
            } else {
                self.queue_drops.fetch_add(dropped, Ordering::Relaxed);
            }
        }
    }

    fn flush(&self, scratch: &mut TxScratch) {
        if !scratch.outgoing.is_empty() {
            let sock = match self.udp_socket.read() {
                Ok(g) => g.clone(),
                Err(p) => p.into_inner().clone(),
            };
            let sent = scratch
                .send_scratch
                .send_batch(sock.as_raw_fd(), &scratch.outgoing);
            if sent < scratch.outgoing.len() {
                self.queue_drops
                    .fetch_add((scratch.outgoing.len() - sent) as u64, Ordering::Relaxed);
            }
            let bufs: Vec<Vec<u8>> = scratch.outgoing.drain(..).map(|(_, p)| p.buf).collect();
            self.packet_pool.give_batch(bufs);
        }
        self.flush_fallback(scratch);
        for (peer, shard, packets, bytes) in scratch.events.drain(..) {
            if let Some(tx) = self.shard_senders.get(shard) {
                let _ = tx.try_send(ShardTask::TxOffloaded {
                    global_id: peer,
                    packets,
                    bytes,
                });
            }
        }
        if self.analytics_shards > 0 {
            let now_ms = self.start.elapsed().as_millis() as u64;
            for (shard, bucket) in scratch.parsed_tcp.iter_mut().enumerate() {
                if bucket.is_empty() {
                    continue;
                }
                let batch = std::mem::take(bucket);
                match self.analytics_txs[shard].try_send((now_ms, AnalyticsInput::Parsed(batch))) {
                    Ok(()) => {}
                    Err(mpsc::TrySendError::Full((_, AnalyticsInput::Parsed(batch))))
                    | Err(mpsc::TrySendError::Disconnected((_, AnalyticsInput::Parsed(batch)))) => {
                        if let Some(analytics) = self.analytics_sinks.get(shard) {
                            let mut guard = match analytics.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            for (peer, tcp) in batch {
                                guard.observe_parsed(peer, &tcp, now_ms);
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn(
    workers: usize,
    snapshot: Arc<RwLock<Arc<TxSnapshot>>>,
    packet_pool: Arc<PacketPool>,
    udp_socket: Arc<RwLock<Arc<UdpSocket>>>,
    shard_senders: Vec<SyncSender<ShardTask>>,
    analytics_txs: Vec<SyncSender<(u64, AnalyticsInput)>>,
    analytics_sinks: Vec<Arc<Mutex<AnalyticsShard>>>,
    queue_drops: Arc<AtomicU64>,
    crypto: Arc<TxCryptoPool>,
    start: Instant,
) -> io::Result<(Arc<TxContext>, Vec<JoinHandle<()>>)> {
    let tcp_analytics = tuning::tcp_analytics_enabled();
    let analytics_shards = analytics_txs.len();
    let workers = workers.max(1);
    let ctx = Arc::new(TxContext {
        snapshot,
        packet_pool,
        udp_socket,
        shard_senders,
        analytics_txs,
        analytics_sinks,
        queue_drops,
        start,
        tcp_analytics,
        workers,
        analytics_shards,
        crypto,
    });
    Ok((ctx, Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead_decrypt_in_place_combined;
    use crate::engine::EpochSlot;
    use crate::session::ReplayWindow;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;
    use std::time::Duration;
    use zeroize::Zeroizing;

    fn test_context(
        snapshot: TxSnapshot,
        pool: Arc<PacketPool>,
        socket: Arc<UdpSocket>,
        shard_tx: SyncSender<ShardTask>,
    ) -> TxContext {
        TxContext {
            snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
            packet_pool: pool,
            udp_socket: Arc::new(RwLock::new(socket)),
            shard_senders: vec![shard_tx],
            analytics_txs: Vec::new(),
            analytics_sinks: Vec::new(),
            queue_drops: Arc::new(AtomicU64::new(0)),
            start: Instant::now(),
            tcp_analytics: false,
            workers: 1,
            analytics_shards: 0,
            crypto: Arc::new(TxCryptoPool::inline(execute_tx_job, 8)),
        }
    }

    #[test]
    fn missing_session_uses_shard_fallback_and_recycles_buffer() {
        let pool = Arc::new(PacketPool::new());
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let (shard_tx, shard_rx) = std::sync::mpsc::sync_channel(4);
        let ctx = test_context(
            TxSnapshot {
                sessions: HashMap::new(),
            },
            pool.clone(),
            socket,
            shard_tx,
        );
        let mut scratch = ctx.scratch();
        let mut buf = vec![0xEEu8; TX_HEADROOM + 5 + 32];
        buf[TX_HEADROOM..TX_HEADROOM + 5].copy_from_slice(b"hello");
        let item = TxItem {
            peer_global: 0,
            packet: buf,
            start: TX_HEADROOM,
            len: 5,
        };
        ctx.process_batch(vec![item], &mut scratch);
        match shard_rx.recv_timeout(Duration::from_millis(100)).unwrap() {
            ShardTask::TunBatch { packets, .. } => {
                assert_eq!(packets, vec![b"hello".to_vec()]);
            }
            _ => panic!("expected fallback TunBatch"),
        }
        assert_eq!(ctx.queue_drops.load(Ordering::Relaxed), 0);
        assert_eq!(pool.take_batch(8).len(), 1);
    }

    #[test]
    fn valid_session_encrypts_with_nonzero_buffer_offset_and_sends() {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let dest = receiver.local_addr().unwrap();
        let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let (shard_tx, _shard_rx) = std::sync::mpsc::sync_channel(4);
        let key = [7u8; 32];
        let epoch = Arc::new(SessionEpoch {
            slot: EpochSlot::Current,
            peer_idx: 0,
            replay_shared: Arc::new(Mutex::new(ReplayWindow::new())),
            local_index: 1,
            remote_index: 42,
            send_key: Arc::new(Zeroizing::new(key)),
            recv_key: Arc::new(Zeroizing::new(key)),
            created_ms: 0,
            is_initiator: true,
            generation: 1,
            confirmed: AtomicBool::new(true),
            send_counter: Arc::new(AtomicU64::new(0)),
        });
        let mut sessions = HashMap::new();
        sessions.insert(
            0,
            TxSession {
                epoch,
                endpoint: dest,
            },
        );
        let pool = Arc::new(PacketPool::new());
        let ctx = test_context(TxSnapshot { sessions }, pool.clone(), sender, shard_tx);
        let mut scratch = ctx.scratch();
        let start = TX_HEADROOM + 10;
        let mut buf = vec![0xCDu8; start + 5 + 32];
        buf[start..start + 5].copy_from_slice(b"hello");
        let item = TxItem {
            peer_global: 0,
            packet: buf,
            start,
            len: 5,
        };
        ctx.process_batch(vec![item], &mut scratch);
        let mut recv_buf = [0u8; 2048];
        let (n, _) = receiver.recv_from(&mut recv_buf).unwrap();
        assert!(n >= 32);
        assert_eq!(recv_buf[0], crate::messages::MSG_TRANSPORT_DATA);
        assert_eq!(u32::from_le_bytes(recv_buf[4..8].try_into().unwrap()), 42);
        assert_eq!(u64::from_le_bytes(recv_buf[8..16].try_into().unwrap()), 0);
        let mut body = recv_buf[16..n].to_vec();
        let plain_len = aead_decrypt_in_place_combined(&key, 0, &mut body, &[]).unwrap();
        assert_eq!(plain_len, 16);
        assert_eq!(&body[..5], b"hello");
        assert!(body[5..16].iter().all(|&b| b == 0));
        assert_eq!(pool.take_batch(8).len(), 1);
    }
}
