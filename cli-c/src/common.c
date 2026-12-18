#include "common.h"
#include "wg_road.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <microhttpd.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig) {
    (void)sig;
    stop_requested = 1;
}

static void secure_zero(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (p && n--) *v++ = 0;
}

static char *dup_str(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (!p) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    memcpy(p, s, n);
    return p;
}

void cli_opts_free(cli_opts *o) {
    if (!o) return;
    if (o->private_key) secure_zero(o->private_key, strlen(o->private_key));
    if (o->preshared_key) secure_zero(o->preshared_key, strlen(o->preshared_key));
    if (o->rest_token) secure_zero(o->rest_token, strlen(o->rest_token));
    free(o->private_key);
    free(o->peer_public_key);
    free(o->preshared_key);
    free(o->endpoint);
    free(o->listen);
    free(o->tun);
    free(o->allowed_ips);
    free(o->config);
    free(o->address);
    free(o->address6);
    free(o->dns);
    free(o->uapi);
    free(o->rest);
    free(o->rest_token);
    free(o->rest_token_file);
    *o = (cli_opts){0};
}

void cli_print_usage(const char *prog, int is_client, FILE *out) {
    if (is_client) {
        fprintf(out,
                "usage: %s --private-key BASE64 --peer-public-key BASE64 --endpoint IP:PORT [options]\n",
                prog);
    } else {
        fprintf(out,
                "usage: %s --private-key BASE64 --peer-public-key BASE64 [--listen IP:PORT] [options]\n",
                prog);
    }
    fprintf(out,
            "options:\n"
            "  --preshared-key BASE64\n"
            "  --listen IP:PORT\n"
            "  --tun NAME              (default wg0)\n"
            "  --allowed-ips CIDR[,CIDR...] (default 0.0.0.0/0)\n"
            "  --endpoint HOST:PORT    IP:PORT or DNS hostname:PORT\n"
            "  --address CIDR          assign address/MTU to the TUN interface\n"
            "  --mtu N                 TUN MTU (default 1420 with --address)\n"
            "  --redirect-gateway      redirect IPv4 (and IPv6 with --address6) default routes\n"
            "  --gateway               enable forwarding + NAT to egress interface\n"
            "  --rest IP:PORT          expose TCP analytics over HTTP REST (/analytics; loopback only by default)\n"
            "  --rest-allow-non-loopback allow plain-HTTP REST bind to a non-loopback address (use a TLS proxy)\n"
            "  --rest-token TOKEN      require Authorization: Bearer TOKEN / X-API-Key (deprecated, visible in ps)\n"
            "  --rest-token-file PATH  read REST token from a 0600 file\n"
            "  --config FILE           load multi-peer [Interface]/[Peer] config file\n"
            "  --workers N             number of protocol worker threads (1..64)\n"
            "  --address6 CIDR         assign IPv6 address to the TUN interface\n"
            "  --dns IP                override /etc/resolv.conf while running\n"
            "  --auto-under-load       enable cookies automatically under handshake flood\n"
            "  --uapi PATH             UAPI Unix socket path (wg showconf/setconf)\n"
            "  --network-backend NAME  link/address/route backend: auto|netlink|cli\n"
            "  --persistent-keepalive SECONDS\n"
            "  --under-load            enable cookie replies\n"
            "  --genkey                generate and print a keypair\n"
            "  --stats                 print stats JSON to stderr on exit\n");
}

static int set_opt(char **dst, const char *val) {
    free(*dst);
    *dst = dup_str(val);
    return 0;
}

static int cli_option_takes_value(const char *a) {
    static const char *const options[] = {
        "--private-key", "--peer-public-key", "--preshared-key", "--endpoint",
        "--listen", "--tun", "--allowed-ips", "--persistent-keepalive",
        "--address", "--mtu", "--rest", "--rest-token", "--rest-token-file", "--config",
        "--workers", "--address6", "--dns", "--uapi", "--network-backend", NULL,
    };
    for (size_t i = 0; options[i]; i++) {
        if (strcmp(a, options[i]) == 0) return 1;
    }
    return 0;
}

int cli_parse_args(int argc, char **argv, int is_client, cli_opts *o) {
    *o = (cli_opts){0};
    o->auto_under_load = 1;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            o->help = 1;
        } else if (strcmp(a, "--under-load") == 0) {
            o->under_load = 1;
        } else if (strcmp(a, "--stats") == 0 || strcmp(a, "--print-stats") == 0) {
            o->print_stats = 1;
        } else if (strcmp(a, "--redirect-gateway") == 0) {
            o->redirect_gateway = 1;
        } else if (strcmp(a, "--gateway") == 0) {
            o->gateway = 1;
        } else if (strcmp(a, "--auto-under-load") == 0) {
            o->auto_under_load = 1;
            o->auto_under_load_set = 1;
        } else if (strcmp(a, "--no-auto-under-load") == 0) {
            o->auto_under_load = -1;
            o->auto_under_load_set = 1;
        } else if (strcmp(a, "--rest-allow-non-loopback") == 0) {
            o->rest_allow_non_loopback = 1;
        } else if (strcmp(a, "--genkey") == 0) {
            o->genkey = 1;
        } else if (cli_option_takes_value(a)) {
            if (i + 1 >= argc) {
                fprintf(stderr, "missing value for %s\n", a);
                return -1;
            }
            const char *v = argv[++i];
            if (strcmp(a, "--private-key") == 0) {
                set_opt(&o->private_key, v);
            } else if (strcmp(a, "--peer-public-key") == 0) {
                set_opt(&o->peer_public_key, v);
            } else if (strcmp(a, "--preshared-key") == 0) {
                set_opt(&o->preshared_key, v);
            } else if (strcmp(a, "--endpoint") == 0) {
                set_opt(&o->endpoint, v);
            } else if (strcmp(a, "--listen") == 0) {
                set_opt(&o->listen, v);
            } else if (strcmp(a, "--tun") == 0) {
                set_opt(&o->tun, v);
            } else if (strcmp(a, "--allowed-ips") == 0) {
                set_opt(&o->allowed_ips, v);
            } else if (strcmp(a, "--persistent-keepalive") == 0) {
                char *end = NULL;
                long val = strtol(v, &end, 10);
                if (!end || end == v || *end != '\0' || val < 0 || val > 65535) {
                    fprintf(stderr, "invalid keepalive value: %s\n", v);
                    return -1;
                }
                o->persistent_keepalive = (int)val;
            } else if (strcmp(a, "--address") == 0) {
                set_opt(&o->address, v);
            } else if (strcmp(a, "--address6") == 0) {
                set_opt(&o->address6, v);
            } else if (strcmp(a, "--dns") == 0) {
                set_opt(&o->dns, v);
            } else if (strcmp(a, "--uapi") == 0) {
                set_opt(&o->uapi, v);
            } else if (strcmp(a, "--network-backend") == 0) {
                if (strcmp(v, "auto") != 0 && strcmp(v, "netlink") != 0 &&
                    strcmp(v, "cli") != 0 && strcmp(v, "ip") != 0) {
                    fprintf(stderr, "invalid network backend: %s (expected auto, netlink or cli)\n", v);
                    return -1;
                }
                if (setenv("WG_NETWORK_BACKEND", v, 1) != 0) {
                    fprintf(stderr, "failed to set WG_NETWORK_BACKEND\n");
                    return -1;
                }
            } else if (strcmp(a, "--rest") == 0) {
                set_opt(&o->rest, v);
            } else if (strcmp(a, "--rest-token") == 0) {
                set_opt(&o->rest_token, v);
            } else if (strcmp(a, "--rest-token-file") == 0) {
                set_opt(&o->rest_token_file, v);
            } else if (strcmp(a, "--config") == 0) {
                set_opt(&o->config, v);
            } else if (strcmp(a, "--workers") == 0) {
                char *end = NULL;
                long val = strtol(v, &end, 10);
                if (!end || end == v || *end != '\0' || val <= 0 || val > 64) {
                    fprintf(stderr, "invalid workers value: %s (1..64)\n", v);
                    return -1;
                }
                o->workers = (unsigned int)val;
            } else if (strcmp(a, "--mtu") == 0) {
                char *end = NULL;
                long val = strtol(v, &end, 10);
                if (!end || end == v || *end != '\0' || val < 68 || val > 65535) {
                    fprintf(stderr, "invalid mtu value: %s\n", v);
                    return -1;
                }
                o->mtu = (int)val;
            }
        } else {
            fprintf(stderr, "unknown argument: %s\n", a);
            return -1;
        }
    }
    if (o->help || o->genkey) return 0;
    if (o->config &&
        (o->private_key || o->peer_public_key || o->preshared_key || o->endpoint ||
         o->listen || o->tun || o->allowed_ips || o->address || o->address6 ||
         o->dns || o->uapi || o->mtu || o->persistent_keepalive || o->under_load ||
         o->auto_under_load_set || o->redirect_gateway || o->gateway || o->workers)) {
        fprintf(stderr, "config-file mode cannot be combined with other tunnel options\n");
        return -1;
    }
    if (!o->config) {
        if (!o->private_key) {
            fprintf(stderr, "--private-key is required\n");
            return -1;
        }
        if (!o->peer_public_key) {
            fprintf(stderr, "--peer-public-key is required\n");
            return -1;
        }
        if (is_client && !o->endpoint) {
            fprintf(stderr, "--endpoint is required for client\n");
            return -1;
        }
    }
    if (!o->listen) {
        o->listen = dup_str(is_client ? "0.0.0.0:0" : "0.0.0.0:51820");
    }
    if (!o->tun) o->tun = dup_str("wg0");
    if (!o->allowed_ips) o->allowed_ips = dup_str("0.0.0.0/0");
    return 0;
}

#define WG_MHD_HARDENING_OPTIONS \
    MHD_OPTION_CONNECTION_TIMEOUT, (unsigned int)10, \
    MHD_OPTION_CONNECTION_MEMORY_LIMIT, (size_t)32768, \
    MHD_OPTION_CONNECTION_LIMIT, (unsigned int)1024, \
    MHD_OPTION_PER_IP_CONNECTION_LIMIT, (unsigned int)256

#if MHD_VERSION >= 0x00097500
typedef enum MHD_Result rest_result_t;
#else
typedef int rest_result_t;
#endif

static rest_result_t rest_send(struct MHD_Connection *connection, unsigned int status,
                               const char *body) {
    struct MHD_Response *resp = MHD_create_response_from_buffer(
        strlen(body), (void *)body, MHD_RESPMEM_MUST_COPY);
    if (!resp) return MHD_NO;
    MHD_add_response_header(resp, "Content-Type", "application/json");
    rest_result_t rc = MHD_queue_response(connection, status, resp);
    MHD_destroy_response(resp);
    return rc;
}

struct rest_ctx {
    wg_ctx *ctx;
    const char *token;
};

static int token_equal(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t diff = la ^ lb;
    size_t n = la > lb ? la : lb;
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = i < la ? (unsigned char)a[i] : 0;
        unsigned char cb = i < lb ? (unsigned char)b[i] : 0;
        diff |= (size_t)(ca ^ cb);
    }
    return diff == 0;
}

static int parse_query_ulong(const char *v, unsigned long *out) {
    if (!v || v[0] == '\0') return 0;
    for (const unsigned char *p = (const unsigned char *)v; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(v, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return 0;
    *out = val;
    return 1;
}

static int rest_request_authorized(struct MHD_Connection *connection, const char *token) {
    if (!token || token[0] == '\0') return 0;
    const char *auth = MHD_lookup_connection_value(connection, MHD_HEADER_KIND,
                                                   "Authorization");
    if (auth && strncmp(auth, "Bearer ", 7) == 0 && token_equal(auth + 7, token)) {
        return 1;
    }
    const char *api = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "X-API-Key");
    if (api && token_equal(api, token)) return 1;
    return 0;
}

static char *alloc_prometheus_buffer(wg_ctx *ctx) {
    size_t cap = 8192;
    const size_t max_cap = 64 * 1024 * 1024;
    while (cap <= max_cap) {
        char *buf = malloc(cap);
        if (!buf) return NULL;
        if (wg_ctx_prometheus(ctx, buf, cap) == 0) return buf;
        const char *err = wg_last_error();
        free(buf);
        if (!err || !strstr(err, "too small")) return NULL;
        if (cap > max_cap / 2) break;
        cap *= 2;
    }
    return NULL;
}

static char *alloc_analytics_buffer(wg_ctx *ctx, size_t offset, size_t limit, int peer_filter) {
    size_t cap = 65536;
    const size_t max_cap = 64 * 1024 * 1024;
    while (cap <= max_cap) {
        char *buf = malloc(cap);
        if (!buf) return NULL;
        if (wg_ctx_analytics_json_page(ctx, offset, limit, peer_filter, buf, cap) == 0) return buf;
        const char *err = wg_last_error();
        free(buf);
        if (!err || !strstr(err, "too small")) return NULL;
        if (cap > max_cap / 2) break;
        cap *= 2;
    }
    return NULL;
}

static rest_result_t rest_handler(void *cls, struct MHD_Connection *connection,
                                  const char *url, const char *method,
                                  const char *version, const char *upload_data,
                                  size_t *upload_data_size, void **con_cls) {
    (void)version;
    (void)upload_data;
    if (*con_cls == NULL) {
        // First call for this request: mark it handled and wait for MHD to
        // deliver the request body (if any) before sending a response.
        *con_cls = (void *)1;
        return MHD_YES;
    }
    if (*upload_data_size != 0) {
        *upload_data_size = 0;
        return MHD_YES;
    }
    struct rest_ctx *rc = (struct rest_ctx *)cls;
    wg_ctx *ctx = rc->ctx;

    if (!rest_request_authorized(connection, rc->token)) {
        return rest_send(connection, MHD_HTTP_UNAUTHORIZED,
                         "{\"error\":\"unauthorized\"}");
    }
    if (strcmp(method, "GET") != 0) {
        return rest_send(connection, MHD_HTTP_METHOD_NOT_ALLOWED,
                         "{\"error\":\"method not allowed\"}");
    }
    if (strcmp(url, "/analytics") != 0 && strcmp(url, "/metrics") != 0 &&
        strcmp(url, "/health") != 0 && strcmp(url, "/prometheus") != 0 &&
        strcmp(url, "/ready") != 0) {
        return rest_send(connection, MHD_HTTP_NOT_FOUND, "{\"error\":\"not found\"}");
    }
    if (strcmp(url, "/health") == 0) {
        return rest_send(connection, MHD_HTTP_OK, "{\"status\":\"ok\"}");
    }
    if (strcmp(url, "/ready") == 0) {
        if (wg_ctx_is_ready(ctx) == 1) {
            return rest_send(connection, MHD_HTTP_OK, "{\"status\":\"ready\"}");
        }
        return rest_send(connection, MHD_HTTP_SERVICE_UNAVAILABLE,
                         "{\"status\":\"not ready\"}");
    }
    if (strcmp(url, "/prometheus") == 0) {
        char *prom = alloc_prometheus_buffer(ctx);
        if (!prom) {
            return rest_send(connection, MHD_HTTP_INTERNAL_SERVER_ERROR,
                             "{\"error\":\"prometheus metrics unavailable\"}");
        }
        struct MHD_Response *resp = MHD_create_response_from_buffer(
            strlen(prom), (void *)prom, MHD_RESPMEM_MUST_COPY);
        if (!resp) {
            free(prom);
            return MHD_NO;
        }
        MHD_add_response_header(resp, "Content-Type", "text/plain; version=0.0.4");
        rest_result_t rc = MHD_queue_response(connection, MHD_HTTP_OK, resp);
        MHD_destroy_response(resp);
        free(prom);
        return rc;
    }
    size_t offset = 0;
    size_t limit = 1000;
    int peer_filter = -1;
    const char *v;
    if ((v = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "offset")) != NULL) {
        unsigned long val = 0;
        if (!parse_query_ulong(v, &val)) {
            return rest_send(connection, MHD_HTTP_BAD_REQUEST,
                             "{\"error\":\"invalid offset\"}");
        }
        offset = (size_t)val;
    }
    if ((v = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "limit")) != NULL) {
        unsigned long val = 0;
        if (!parse_query_ulong(v, &val)) {
            return rest_send(connection, MHD_HTTP_BAD_REQUEST,
                             "{\"error\":\"invalid limit\"}");
        }
        limit = (size_t)(val > 10000 ? 10000 : val);
    }
    if ((v = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "peer")) != NULL) {
        unsigned long val = 0;
        if (!parse_query_ulong(v, &val) || val > 0x7fffffffUL) {
            return rest_send(connection, MHD_HTTP_BAD_REQUEST,
                             "{\"error\":\"invalid peer\"}");
        }
        peer_filter = (int)val;
    }
    char *buf = alloc_analytics_buffer(ctx, offset, limit, peer_filter);
    if (!buf) {
        return rest_send(connection, MHD_HTTP_INTERNAL_SERVER_ERROR,
                         "{\"error\":\"analytics unavailable\"}");
    }
    rest_result_t result_code = rest_send(connection, MHD_HTTP_OK, buf);
    free(buf);
    return result_code;
}

static int host_is_loopback(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        return (ntohl(a4.s_addr) >> 24) == 127;
    }
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&a6) != 0;
    }
    return 0;
}

static int parse_rest_host(const char *listen, char *host, size_t host_cap,
                           const char **port_str_out) {
    const char *port_str = NULL;
    if (listen[0] == '[') {
        const char *close = strchr(listen, ']');
        if (!close || close[1] != ':') {
            fprintf(stderr, "invalid --rest IPv6 address (expected [ADDR]:PORT): %s\n", listen);
            return 0;
        }
        size_t host_len = (size_t)(close - listen - 1);
        if (host_len == 0 || host_len >= host_cap) {
            fprintf(stderr, "invalid --rest host: %s\n", listen);
            return 0;
        }
        memcpy(host, listen + 1, host_len);
        host[host_len] = '\0';
        port_str = close + 2;
    } else {
        const char *colon = strrchr(listen, ':');
        if (!colon || colon == listen) {
            fprintf(stderr, "invalid --rest address (expected IP:PORT): %s\n", listen);
            return 0;
        }
        size_t host_len = (size_t)(colon - listen);
        if (host_len >= host_cap) {
            fprintf(stderr, "invalid --rest host: %s\n", listen);
            return 0;
        }
        memcpy(host, listen, host_len);
        host[host_len] = '\0';
        port_str = colon + 1;
    }
    if (port_str[0] == '\0') {
        fprintf(stderr, "invalid --rest port: %s\n", port_str);
        return 0;
    }
    *port_str_out = port_str;
    return 1;
}

static int rest_listen_allowed(const char *listen, int allow_non_loopback) {
    char host[128];
    const char *port_str = NULL;
    if (!parse_rest_host(listen, host, sizeof(host), &port_str)) return 0;
    (void)port_str;
    if (!host_is_loopback(host) && !allow_non_loopback) {
        fprintf(stderr,
                "refusing to bind REST API to non-loopback address %s over plain HTTP; bind loopback, use a TLS reverse proxy, or pass --rest-allow-non-loopback\n",
                host);
        return 0;
    }
    return 1;
}

static struct MHD_Daemon *start_rest_api(const char *listen, struct rest_ctx *ctx,
                                         int allow_non_loopback) {
    char host[128];
    const char *port_str = NULL;
    if (!parse_rest_host(listen, host, sizeof(host), &port_str)) {
        return NULL;
    }
    char *end = NULL;
    long port = strtol(port_str, &end, 10);
    if (!end || *end != '\0' || port <= 0 || port > 65535) {
        fprintf(stderr, "invalid --rest port: %s\n", port_str);
        return NULL;
    }
    unsigned int flags = MHD_USE_INTERNAL_POLLING_THREAD;
    if (!host_is_loopback(host)) {
        if (!allow_non_loopback) {
            fprintf(stderr,
                    "refusing to bind REST API to non-loopback address %s over plain HTTP; bind loopback, use a TLS reverse proxy, or pass --rest-allow-non-loopback\n",
                    host);
            return NULL;
        }
        fprintf(stderr,
                "warning: REST API bound to a non-loopback address over plain HTTP; bind loopback or place it behind a TLS proxy\n");
    }
    if (strcmp(host, "0.0.0.0") == 0) {
        return MHD_start_daemon(flags, (uint16_t)port, NULL, NULL, rest_handler, ctx,
                                WG_MHD_HARDENING_OPTIONS, MHD_OPTION_END);
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0 || !res || res->ai_family == AF_UNSPEC) {
        fprintf(stderr, "invalid --rest host: %s (%s)\n", host, gai_strerror(rc));
        if (res) freeaddrinfo(res);
        return NULL;
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    if (res->ai_addrlen > sizeof(ss)) {
        freeaddrinfo(res);
        fprintf(stderr, "invalid --rest address length\n");
        return NULL;
    }
    memcpy(&ss, res->ai_addr, res->ai_addrlen);
    if (ss.ss_family == AF_INET) {
        ((struct sockaddr_in *)&ss)->sin_port = htons((uint16_t)port);
    } else if (ss.ss_family == AF_INET6) {
        ((struct sockaddr_in6 *)&ss)->sin6_port = htons((uint16_t)port);
        flags |= MHD_USE_IPv6;
    } else {
        freeaddrinfo(res);
        fprintf(stderr, "unsupported --rest address family: %s\n", listen);
        return NULL;
    }
#if MHD_VERSION >= 0x00097706
    socklen_t addr_len = (socklen_t)res->ai_addrlen;
    freeaddrinfo(res);
    return MHD_start_daemon(flags, (uint16_t)port, NULL, NULL, rest_handler, ctx,
                            WG_MHD_HARDENING_OPTIONS,
                            MHD_OPTION_SOCK_ADDR_LEN, (unsigned int)addr_len,
                            (const struct sockaddr *)&ss, MHD_OPTION_END);
#else
    freeaddrinfo(res);
    return MHD_start_daemon(flags, (uint16_t)port, NULL, NULL, rest_handler, ctx,
                            WG_MHD_HARDENING_OPTIONS,
                            MHD_OPTION_SOCK_ADDR, (const struct sockaddr *)&ss,
                            MHD_OPTION_END);
#endif
}

static void free_token(char *token) {
    if (!token) return;
    secure_zero(token, strlen(token));
    free(token);
}

static char *read_token_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        fprintf(stderr, "stat token file %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "token file %s is not a regular file\n", path);
        return NULL;
    }
    if ((st.st_mode & 0777) & 0077) {
        fprintf(stderr, "token file %s is accessible by group/other; chmod 600 it\n", path);
        return NULL;
    }
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "open token file %s: %s\n", path, strerror(errno));
        return NULL;
    }
    char buf[4097];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    int err = ferror(f);
    fclose(f);
    buf[n] = '\0';
    if (err) {
        secure_zero(buf, sizeof(buf));
        fprintf(stderr, "read token file %s failed\n", path);
        return NULL;
    }
    if (n >= sizeof(buf) - 1) {
        secure_zero(buf, sizeof(buf));
        fprintf(stderr, "token file %s is too large\n", path);
        return NULL;
    }
    char *start = buf;
    while (*start && isspace((unsigned char)*start)) start++;
    char *end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) end--;
    *end = '\0';
    if (*start == '\0') {
        secure_zero(buf, sizeof(buf));
        fprintf(stderr, "token file %s is empty\n", path);
        return NULL;
    }
    char *out = dup_str(start);
    secure_zero(buf, sizeof(buf));
    return out;
}

int cli_run_tunnel(int is_client, const cli_opts *o) {
    (void)is_client;
    if (o->genkey) {
        char priv_b64[45] = {0};
        char pub_b64[45] = {0};
        wg_generate_keypair(priv_b64, pub_b64);
        const char *err = wg_last_error();
        if (err && err[0] != '\0') {
            fprintf(stderr, "key generation failed: %s\n", err);
            return 2;
        }
        printf("%s %s\n", priv_b64, pub_b64);
        return 0;
    }
    wg_config cfg = {
        .private_key = o->private_key,
        .listen_addr = o->listen,
        .tun_name = o->tun,
        .peer_public_key = o->peer_public_key,
        .preshared_key = o->preshared_key,
        .endpoint = o->endpoint,
        .allowed_ips = o->allowed_ips,
        .persistent_keepalive_secs = (uint16_t)o->persistent_keepalive,
        .under_load = o->under_load,
        .address = o->address,
        .mtu = (uint16_t)o->mtu,
        .redirect_gateway = o->redirect_gateway,
        .gateway = o->gateway,
        .workers = o->workers,
        .address6 = o->address6,
        .dns = o->dns,
        .auto_under_load = o->auto_under_load,
        .uapi_path = o->uapi,
    };
    char file_rest[256] = {0};
    const char *rest_listen = o->rest;
    wg_ctx *ctx = NULL;
    if (o->config) {
        ctx = wg_ctx_new_from_file(o->config, file_rest, sizeof(file_rest));
        if (ctx && !rest_listen && file_rest[0] != '\0') {
            rest_listen = file_rest;
        }
    } else {
        ctx = wg_ctx_new(&cfg);
    }
    if (!ctx) {
        fprintf(stderr, "wg_ctx_new failed: %s\n", wg_last_error());
        return 2;
    }
    char *file_token = NULL;
    const char *rest_token = o->rest_token;
    if (rest_listen && (!rest_token || rest_token[0] == '\0')) {
        const char *token_file = o->rest_token_file;
        if (!token_file || token_file[0] == '\0') {
            const char *env_file = getenv("WG_REST_TOKEN_FILE");
            if (env_file && env_file[0] != '\0') token_file = env_file;
        }
        if (token_file && token_file[0] != '\0') {
            file_token = read_token_file(token_file);
            if (!file_token) {
                wg_ctx_free(ctx);
                return 2;
            }
            rest_token = file_token;
        } else {
            const char *env_token = getenv("WG_REST_TOKEN");
            if (env_token && env_token[0] != '\0') rest_token = env_token;
        }
    }
    if (o->rest_token && o->rest_token[0] != '\0') {
        fprintf(stderr, "warning: --rest-token exposes the token in process arguments; prefer --rest-token-file or WG_REST_TOKEN_FILE\n");
    }
    if (rest_listen && (!rest_token || rest_token[0] == '\0')) {
        fprintf(stderr, "REST API requires a non-empty --rest-token-file, WG_REST_TOKEN_FILE, WG_REST_TOKEN or --rest-token\n");
        wg_ctx_free(ctx);
        free_token(file_token);
        return 2;
    }
    if (rest_listen && !rest_listen_allowed(rest_listen, o->rest_allow_non_loopback)) {
        wg_ctx_free(ctx);
        free_token(file_token);
        return 2;
    }

    stop_requested = 0;
    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (wg_ctx_start(ctx) != 0) {
        fprintf(stderr, "wg_ctx_start failed: %s\n", wg_last_error());
        wg_ctx_free(ctx);
        free_token(file_token);
        return 2;
    }
    struct MHD_Daemon *mhd = NULL;
    struct rest_ctx rctx = { .ctx = ctx, .token = rest_token };
    if (rest_listen && !wg_ctx_is_secondary(ctx)) {
        mhd = start_rest_api(rest_listen, &rctx, o->rest_allow_non_loopback);
        if (!mhd) {
            fprintf(stderr, "failed to start REST API on %s\n", rest_listen);
            wg_ctx_stop(ctx);
            wg_ctx_free(ctx);
            free_token(file_token);
            return 2;
        }
    }
    while (!stop_requested && !wg_ctx_is_finished(ctx)) {
        usleep(20000);
    }
    if (mhd) {
        MHD_stop_daemon(mhd);
        mhd = NULL;
    }
    if (wg_ctx_stop(ctx) != 0) {
        fprintf(stderr, "wg_ctx_stop failed: %s\n", wg_last_error());
        wg_ctx_free(ctx);
        free_token(file_token);
        return 2;
    }
    if (o->print_stats) {
        wg_stats st = {0};
        if (wg_ctx_stats(ctx, &st) == 0) {
            fprintf(stderr,
                    "{\"tx_packets\":%llu,\"rx_packets\":%llu,\"tx_bytes\":%llu,\"rx_bytes\":%llu,"
                    "\"handshakes\":%llu,\"rekeys\":%llu,\"cookies_sent\":%llu,\"dropped\":%llu,\"queued\":%llu}\n",
                    (unsigned long long)st.tx_packets, (unsigned long long)st.rx_packets,
                    (unsigned long long)st.tx_bytes, (unsigned long long)st.rx_bytes,
                    (unsigned long long)st.handshakes, (unsigned long long)st.rekeys,
                    (unsigned long long)st.cookies_sent, (unsigned long long)st.dropped,
                    (unsigned long long)st.queued);
        }
    }
    wg_ctx_free(ctx);
    free_token(file_token);
    return 0;
}
