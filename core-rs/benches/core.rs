use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use std::hint::black_box;
use std::net::IpAddr;
use wg_road::crypto::{public_key, random_key};
use wg_road::handshake::{
    create_initiation, create_response, process_initiation, process_response,
};
use wg_road::session::Session;
use wg_road::{AllowedIp, Analytics, RouteTable};

fn bench_route_lookup_100k(c: &mut Criterion) {
    let count = 100_000u32;
    let mut table = RouteTable::new();
    for i in 0..count {
        let ip = std::net::Ipv4Addr::from(0x0a00_0000u32 + i);
        table.insert(&AllowedIp::new(IpAddr::V4(ip), 32).unwrap(), i as usize);
    }
    let targets: Vec<IpAddr> = (0..1024)
        .map(|i| {
            IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000u32 + ((i * 97) % count),
            ))
        })
        .collect();
    let mut idx = 0usize;
    c.bench_function("route_lookup_100k_peers", |b| {
        b.iter(|| {
            idx = (idx + 1) % targets.len();
            black_box(table.lookup(black_box(targets[idx])))
        })
    });
}

fn bench_handshake(c: &mut Criterion) {
    let i_priv = random_key().unwrap();
    let i_pub = public_key(&i_priv);
    let r_priv = random_key().unwrap();
    let r_pub = public_key(&r_priv);
    let psk = [0u8; 32];
    c.bench_function("handshake_initiation", |b| {
        b.iter(|| {
            let (_state, msg) =
                create_initiation(&i_priv, &i_pub, &r_pub, 42, [7u8; 12], None).unwrap();
            black_box(msg)
        })
    });
    c.bench_function("handshake_full_roundtrip", |b| {
        b.iter(|| {
            let (ist, imsg) =
                create_initiation(&i_priv, &i_pub, &r_pub, 42, [7u8; 12], None).unwrap();
            let rstate = process_initiation(&r_priv, &r_pub, &imsg).unwrap();
            let (_rkeys, rmsg) = create_response(&rstate, &r_priv, &r_pub, &psk, 43, None).unwrap();
            let keys = process_response(&ist, &i_priv, &i_pub, &psk, &rmsg).unwrap();
            black_box(keys.send_key)
        })
    });
}

fn bench_transport(c: &mut Criterion) {
    let ka = random_key().unwrap();
    let kb = random_key().unwrap();
    let mut enc = Session::new(1, 2, ka, kb, 0, true);
    let payload = vec![0x5au8; 1420];
    c.bench_function("transport_encrypt_1420", |b| {
        b.iter(|| black_box(enc.encrypt(black_box(&payload), 0).unwrap()))
    });
    let mut out = Vec::with_capacity(4096);
    c.bench_function("transport_encrypt_1420_into_reused", |b| {
        b.iter(|| {
            enc.encrypt_into(black_box(&payload), 0, &mut out).unwrap();
            black_box(out.len())
        })
    });
    c.bench_function("transport_decrypt_1420", |b| {
        b.iter_batched(
            || {
                let mut a = Session::new(1, 2, ka, kb, 0, true);
                let ct = a.encrypt(&payload, 0).unwrap();
                (ct, Session::new(2, 1, kb, ka, 0, false))
            },
            |(ct, mut b_sess)| black_box(b_sess.decrypt(&ct, 0).unwrap()),
            BatchSize::SmallInput,
        )
    });
    c.bench_function("transport_decrypt_1420_in_place", |b| {
        b.iter_batched(
            || {
                let mut a = Session::new(1, 2, ka, kb, 0, true);
                let mut packet = Vec::with_capacity(4096);
                a.encrypt_into(&payload, 0, &mut packet).unwrap();
                (packet, Session::new(2, 1, kb, ka, 0, false))
            },
            |(mut packet, mut b_sess)| {
                b_sess.decrypt_in_place(&mut packet, 0).unwrap();
                black_box(packet.len())
            },
            BatchSize::SmallInput,
        )
    });
}

fn bench_analytics_page_100k(c: &mut Criterion) {
    let keys: Vec<String> = (0..100_000).map(|i| format!("peer-key-{i}")).collect();
    let analytics = Analytics::new(keys);
    c.bench_function("analytics_page_1000_of_100k_peers", |b| {
        b.iter(|| black_box(analytics.json_page(50_000, 1000, None)))
    });
}

criterion_group!(
    benches,
    bench_route_lookup_100k,
    bench_handshake,
    bench_transport,
    bench_analytics_page_100k
);
criterion_main!(benches);
