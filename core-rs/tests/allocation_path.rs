use core_rs::crypto::random_key;
use core_rs::session::Session;
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[test]
fn transport_packet_path_has_no_per_packet_allocations() {
    let key_a = random_key().unwrap();
    let key_b = random_key().unwrap();
    let payload = vec![0x5au8; 1420];
    let mut out = Vec::with_capacity(4096);
    let mut enc = Session::new(1, 2, key_a, key_b, 0, true);
    let mut dec = Session::new(2, 1, key_b, key_a, 0, false);
    let mut packet = Vec::with_capacity(4096);

    // Warm up once; the buffers below are then reused for every iteration.
    enc.encrypt_into(&payload, 0, &mut out).unwrap();
    packet.extend_from_slice(&out);
    dec.decrypt_in_place(&mut packet, 0).unwrap();

    let before = ALLOCS.load(Ordering::SeqCst);
    for _ in 0..100 {
        enc.encrypt_into(&payload, 0, &mut out).unwrap();
        packet.clear();
        packet.extend_from_slice(&out);
        dec.decrypt_in_place(&mut packet, 0).unwrap();
        black_box(packet.len());
    }
    let after = ALLOCS.load(Ordering::SeqCst);
    assert_eq!(
        after - before,
        0,
        "in-place transport encrypt/decrypt allocated per-packet buffers"
    );
}
