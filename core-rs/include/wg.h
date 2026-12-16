#ifndef WG_CORE_H
#define WG_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque tunnel context.
 *
 * Threading: individual functions are internally synchronized, but the caller
 * must ensure that wg_ctx_free() is not called concurrently with any other
 * operation on the same context (and no operation may continue after free).
 * The wg_config / output buffers must remain valid only for the duration of
 * each call. ABI version 1 covers the struct layouts below; incompatible
 * layout changes require bumping WG_C_API_VERSION. */
typedef struct wg_ctx wg_ctx;

/* Configuration for a single-peer userspace tunnel. All strings are UTF-8,
 * NUL-terminated. Keys are standard base64 (44 characters for 32 bytes). */
typedef struct wg_config {
    const char *private_key;            /* local static private key (base64, required) */
    const char *listen_addr;            /* UDP bind address, e.g. "0.0.0.0:51820" (required) */
    const char *tun_name;               /* TUN interface name, NULL/"" -> "wg0" */
    const char *peer_public_key;        /* remote static public key (base64, required) */
    const char *preshared_key;          /* optional base64 PSK, NULL/"" -> none */
    const char *endpoint;               /* remote UDP endpoint "ip:port" or "host:port", optional for server */
    const char *allowed_ips;            /* comma-separated CIDR list, e.g. "0.0.0.0/0" */
    uint16_t persistent_keepalive_secs; /* 0 -> disabled */
    int under_load;                     /* non-zero enables cookie replies */
    const char *address;                /* optional TUN CIDR, e.g. "10.99.0.1/24" */
    uint16_t mtu;                       /* optional TUN MTU, 0 -> default 1420 when address set */
    int redirect_gateway;               /* client: redirect IPv4 default route (and IPv6 when address6 is set) through TUN */
    int gateway;                        /* server: enable forwarding + NAT to egress interface */
    uint32_t workers;                   /* protocol worker shards, 0 -> default */
    const char *address6;               /* optional IPv6 TUN CIDR */
    const char *dns;                    /* optional DNS resolver IP written while running */
    int auto_under_load;                /* 0 = default (enabled), 1 = enabled, -1 = disabled */
    const char *uapi_path;              /* optional UAPI Unix socket path */
} wg_config;

typedef struct wg_stats {
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t handshakes;
    uint64_t rekeys;
    uint64_t cookies_sent;
    uint64_t dropped;
    uint64_t queued;
} wg_stats;

/* C ABI version (bump on incompatible wg_config/wg_stats layout changes). */
#define WG_C_API_VERSION 1
uint32_t wg_abi_version(void);

/* Library version string (static storage). */
const char *wg_version(void);

/* Last error for the calling thread (empty string if none). */
const char *wg_last_error(void);

/* Generate a Curve25519 keypair as base64 strings.
 * Both buffers must be at least 45 bytes long. On OS RNG failure the buffers
 * are set to empty strings and wg_last_error() describes the error. */
void wg_generate_keypair(char *priv_b64, char *pub_b64);

/* Derive base64 public key from base64 private key. pub_b64 needs >= 45 bytes.
 * Returns 0 on success, -1 on error. */
int wg_public_key(const char *priv_b64, char *pub_b64);

/* Create a tunnel context from configuration. Returns NULL on error. */
wg_ctx *wg_ctx_new(const wg_config *cfg);

/* Create a tunnel context from a multi-peer config file ([Interface] + [Peer]...).
 * If the config contains Rest=..., the address is copied into rest_buf. */
wg_ctx *wg_ctx_new_from_file(const char *path, char *rest_buf, size_t rest_buf_len);

/* Stop (if running) and free a context. */
void wg_ctx_free(wg_ctx *ctx);

/* Start the background event loop and TUN/UDP runtime.
 * Returns 0 on success (TUN and socket ready), -1 on error. */
int wg_ctx_start(wg_ctx *ctx);

/* Stop the runtime and join its thread. Returns 0 on success, -1 on error. */
int wg_ctx_stop(wg_ctx *ctx);

/* Returns 1 if the runtime thread has finished, 0 if still running or not started. */
int wg_ctx_is_finished(const wg_ctx *ctx);

/* Returns 1 if this context is a secondary TUN-queue helper attached to a live
 * primary instance on the same TUN (skips UDP/UAPI/network changes), else 0. */
int wg_ctx_is_secondary(const wg_ctx *ctx);

/* Returns 1 if the runtime is running and its workers are healthy. */
int wg_ctx_is_ready(const wg_ctx *ctx);

/* Copy current statistics into *out. Returns 0 on success. */
int wg_ctx_stats(const wg_ctx *ctx, wg_stats *out);

/* Write the current analytics snapshot as JSON into buf.
 * JSON shape: {"tcp":{"opened":N,"closed":N,"active":N,"failed":N},
 *   "total_peers":N,"offset":0,"limit":N,"peers":[
 *   {"peer":0,"public_key":"...","tcp":{...},
 *    "traffic":{"tx_packets":N,"tx_bytes":N,"rx_packets":N,
 *               "rx_bytes":N,"handshakes":N}}]}
 * Returns 0 on success, -1 on error (NULL/small buffer). */
int wg_ctx_analytics_json(const wg_ctx *ctx, char *buf, size_t buf_len);

/* Write Prometheus exposition text (global TCP totals plus per-peer traffic,
 * handshake and TCP metrics). Returns 0 or -1. */
int wg_ctx_prometheus(const wg_ctx *ctx, char *buf, size_t buf_len);

/* Paginated analytics JSON (same shape as wg_ctx_analytics_json).
 * offset/limit select a range of peers; peer_filter selects a single peer
 * by index when >= 0, or all peers when < 0. */
int wg_ctx_analytics_json_page(const wg_ctx *ctx, size_t offset, size_t limit,
                               int peer_filter, char *buf, size_t buf_len);

#ifdef __cplusplus
}
#endif

#endif /* WG_CORE_H */
