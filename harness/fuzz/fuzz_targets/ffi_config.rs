#![no_main]
use core_rs::ffi::{
    wg_ctx_free, wg_ctx_new, wg_ctx_new_from_file, wg_generate_keypair, wg_public_key, WgConfig,
};
use libfuzzer_sys::fuzz_target;
use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

fn cstring_lossy(data: &[u8]) -> CString {
    let text = String::from_utf8_lossy(data).replace('\0', "");
    CString::new(text).unwrap_or_else(|_| CString::new("").unwrap())
}

fuzz_target!(|data: &[u8]| {
    // Key helpers accept arbitrary base64 strings / output buffers.
    let mut out = [0 as c_char; 46];
    let s = cstring_lossy(data);
    unsafe {
        let _ = wg_public_key(s.as_ptr(), out.as_mut_ptr());
        wg_generate_keypair(out.as_mut_ptr(), ptr::null_mut());
    }

    // Valid base keys reach the endpoint/allowed-ips/listen/TUN parsers; the
    // invalid-input paths are exercised by wg_ctx_new_from_file as well.
    let private = CString::new("rFmF/eGFE+S2rbUn9SYo0z+3GB7ZhiFoobJ/YOgQSAw=").unwrap();
    let peer = CString::new("w9EiQ1PgGQjBsjm8NvSKOo3aVJgNU6rIHFedaYWX2Sk=").unwrap();
    let listen = cstring_lossy(&data[..data.len().min(32)]);
    let allowed = CString::new(String::from_utf8_lossy(data).replace('\0', "")).unwrap();
    let tun = CString::new("fuzz0").unwrap();
    let cfg = WgConfig {
        private_key: private.as_ptr(),
        listen_addr: listen.as_ptr(),
        tun_name: tun.as_ptr(),
        peer_public_key: peer.as_ptr(),
        preshared_key: ptr::null(),
        endpoint: ptr::null(),
        allowed_ips: allowed.as_ptr(),
        persistent_keepalive_secs: 0,
        under_load: 0,
        address: ptr::null(),
        mtu: 0,
        redirect_gateway: 0,
        gateway: 0,
        workers: 1,
        address6: ptr::null(),
        dns: ptr::null(),
        auto_under_load: -1,
        uapi_path: ptr::null(),
    };
    unsafe {
        let ctx = wg_ctx_new(&cfg);
        if !ctx.is_null() {
            wg_ctx_free(ctx);
        }
        let path = CString::new("/nonexistent/wg-road-fuzz.conf").unwrap();
        let ctx = wg_ctx_new_from_file(path.as_ptr(), ptr::null_mut(), 0);
        if !ctx.is_null() {
            wg_ctx_free(ctx);
        }
    }
});
