#include "wg_road.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "C API test failed: %s (%s:%d)\n", msg, __FILE__,  \
                    __LINE__);                                                 \
            return 1;                                                          \
        }                                                                      \
    } while (0)

int main(void) {
    char priv[45] = {0};
    char pub[45] = {0};
    char pub2[45] = {0};

    CHECK(wg_version() != NULL && strlen(wg_version()) > 0, "wg_version");
    CHECK(wg_abi_version() == WG_C_API_VERSION, "wg_abi_version");
    wg_generate_keypair(priv, pub);
    CHECK(strlen(priv) == 44, "private key base64 length");
    CHECK(strlen(pub) == 44, "public key base64 length");
    CHECK(wg_public_key(priv, pub2) == 0, "wg_public_key success");
    CHECK(strcmp(pub, pub2) == 0, "derived public key matches keypair");
    CHECK(wg_public_key("not-a-key", pub2) == -1, "wg_public_key rejects garbage");
    CHECK(strlen(wg_last_error()) > 0, "last error populated");

    wg_config cfg = {
        .private_key = priv,
        .listen_addr = "127.0.0.1:0",
        .tun_name = "wgc-test0",
        .peer_public_key = pub, /* self-peer is fine for context construction */
        .allowed_ips = "10.200.0.0/24",
    };
    wg_ctx *ctx = wg_ctx_new(&cfg);
    CHECK(ctx != NULL, "wg_ctx_new valid config");
    wg_stats st = {0};
    CHECK(wg_ctx_stats(ctx, &st) == 0, "wg_ctx_stats before start");
    CHECK(st.tx_packets == 0 && st.rx_packets == 0 && st.handshakes == 0,
          "stats are zero before start");
    char analytics[4096] = {0};
    CHECK(wg_ctx_analytics_json(NULL, analytics, sizeof(analytics)) == -1,
          "analytics_json(NULL) rejected");
    CHECK(wg_ctx_analytics_json(ctx, NULL, sizeof(analytics)) == -1,
          "analytics_json NULL buffer rejected");
    CHECK(wg_ctx_analytics_json(ctx, analytics, 4) == -1,
          "analytics_json small buffer rejected");
    CHECK(wg_ctx_analytics_json(ctx, analytics, sizeof(analytics)) == 0,
          "analytics_json before start");
    CHECK(strstr(analytics, "\"tcp\"") != NULL && strstr(analytics, "\"peers\"") != NULL,
          "analytics_json shape");
    char page_buf[4096] = {0};
    CHECK(wg_ctx_analytics_json_page(NULL, 0, 10, -1, page_buf, sizeof(page_buf)) == -1,
          "analytics_json_page(NULL) rejected");
    CHECK(wg_ctx_analytics_json_page(ctx, 0, 10, -1, page_buf, sizeof(page_buf)) == 0,
          "analytics_json_page before start");
    char prom_buf[2048] = {0};
    CHECK(wg_ctx_prometheus(NULL, prom_buf, sizeof(prom_buf)) == -1, "prometheus(NULL) rejected");
    CHECK(wg_ctx_prometheus(ctx, prom_buf, sizeof(prom_buf)) == 0, "prometheus before start");
    CHECK(strstr(prom_buf, "wg_tcp_connections_opened_total") != NULL, "prometheus metrics");
    CHECK(strstr(page_buf, "\"total_peers\"") != NULL &&
              strstr(page_buf, "\"offset\":0") != NULL &&
              strstr(page_buf, "\"limit\":10") != NULL,
          "analytics_json_page metadata");
    CHECK(wg_ctx_is_finished(ctx) == 0, "not started is not reported finished");
    CHECK(wg_ctx_is_ready(ctx) == 0, "not started is not reported ready");
    CHECK(wg_ctx_is_ready(NULL) == 0, "wg_ctx_is_ready(NULL)");
    CHECK(wg_ctx_stop(ctx) == 0, "stop before start is safe");
    wg_ctx_free(ctx);

    /* NULL and invalid configuration handling. */
    CHECK(wg_ctx_new(NULL) == NULL, "wg_ctx_new(NULL)");
    CHECK(strlen(wg_last_error()) > 0, "NULL config sets last error");
    CHECK(wg_ctx_start(NULL) == -1, "wg_ctx_start(NULL)");
    CHECK(wg_ctx_stop(NULL) == -1, "wg_ctx_stop(NULL)");
    CHECK(wg_ctx_stats(NULL, &st) == -1, "wg_ctx_stats(NULL, out)");
    CHECK(wg_ctx_is_finished(NULL) == 1, "wg_ctx_is_finished(NULL)");
    wg_ctx_free(NULL); /* must be a no-op */

    wg_config bad = cfg;
    bad.private_key = "not-base64";
    CHECK(wg_ctx_new(&bad) == NULL, "invalid private key rejected");
    bad = cfg;
    bad.peer_public_key = "not-base64";
    CHECK(wg_ctx_new(&bad) == NULL, "invalid peer public key rejected");
    bad = cfg;
    bad.preshared_key = "not-base64";
    CHECK(wg_ctx_new(&bad) == NULL, "invalid preshared key rejected");
    bad = cfg;
    bad.endpoint = "not-an-endpoint";
    CHECK(wg_ctx_new(&bad) == NULL, "invalid endpoint rejected");
    bad = cfg;
    bad.endpoint = "localhost:12345";
    wg_ctx *resolved_ctx = wg_ctx_new(&bad);
    CHECK(resolved_ctx != NULL, "DNS hostname endpoint accepted");
    wg_ctx_free(resolved_ctx);
    bad = cfg;
    bad.allowed_ips = "not-a-cidr";
    CHECK(wg_ctx_new(&bad) == NULL, "invalid allowed_ips rejected");
    bad = cfg;
    bad.allowed_ips = "";
    CHECK(wg_ctx_new(&bad) == NULL, "empty allowed_ips rejected");
    bad = cfg;
    bad.listen_addr = "not-an-address";
    CHECK(wg_ctx_new(&bad) == NULL, "bad listen address rejected");
    bad = cfg;
    bad.private_key = NULL;
    CHECK(wg_ctx_new(&bad) == NULL, "NULL private key rejected");
    bad = cfg;
    bad.peer_public_key = NULL;
    CHECK(wg_ctx_new(&bad) == NULL, "NULL peer public key rejected");

    /* Busy UDP port: start fails cleanly without touching TUN, stop is a no-op. */
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(sock >= 0, "socket()");
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(sock, (struct sockaddr *)&sin, sizeof(sin)) == 0, "bind()");
    socklen_t slen = sizeof(sin);
    CHECK(getsockname(sock, (struct sockaddr *)&sin, &slen) == 0, "getsockname()");
    char busy_addr[64];
    snprintf(busy_addr, sizeof(busy_addr), "127.0.0.1:%u", ntohs(sin.sin_port));
    wg_config busy_cfg = cfg;
    busy_cfg.listen_addr = busy_addr;
    wg_ctx *busy_ctx = wg_ctx_new(&busy_cfg);
    CHECK(busy_ctx != NULL, "wg_ctx_new busy config");
    CHECK(wg_ctx_start(busy_ctx) == -1, "start on busy UDP port fails");
    CHECK(strstr(wg_last_error(), "bind UDP") != NULL, "busy port reports bind error");
    CHECK(wg_ctx_stop(busy_ctx) == 0, "stop after failed start");
    wg_ctx_free(busy_ctx);
    close(sock);

    /* Invalid TUN name must fail during start (before/at TUNSETIFF). */
    wg_config tun_cfg = cfg;
    tun_cfg.tun_name = "this_tun_name_is_way_too_long";
    wg_ctx *tun_ctx = wg_ctx_new(&tun_cfg);
    CHECK(tun_ctx != NULL, "ctx with long tun name constructs");
    CHECK(wg_ctx_start(tun_ctx) == -1, "invalid tun name fails start");
    CHECK(strlen(wg_last_error()) > 0, "start failure sets last error");
    CHECK(wg_ctx_stop(tun_ctx) == 0, "stop after failed start with tun error");
    wg_ctx_free(tun_ctx);

    /* Multi-peer config file API. */
    char priv_b[45] = {0}, pub_b[45] = {0};
    wg_generate_keypair(priv_b, pub_b);
    char conf_path[] = "/tmp/wg-capi-test-XXXXXX";
    int fd = mkstemp(conf_path);
    CHECK(fd >= 0, "mkstemp config");
    FILE *cf = fdopen(fd, "w");
    CHECK(cf != NULL, "fdopen config");
    fprintf(cf, "[Interface]\nPrivateKey=%s\nListen=127.0.0.1:0\nAddress=10.99.0.2/24\nGateway=true\nRest=127.0.0.1:9191\n", priv);
    fprintf(cf, "[Peer]\nPublicKey=%s\nAllowedIPs=10.99.0.1/32\n", pub);
    fprintf(cf, "[Peer]\nPublicKey=%s\nAllowedIPs=10.99.0.2/32\n", pub_b);
    fclose(cf);
    char conf_rest[64] = {0};
    wg_ctx *file_ctx = wg_ctx_new_from_file(conf_path, conf_rest, sizeof(conf_rest));
    CHECK(file_ctx != NULL, "multi-peer config file accepted");
    CHECK(strcmp(conf_rest, "127.0.0.1:9191") == 0, "config Rest parsed");
    /* Page API on a multi-peer context (not started yet). */
    char multi_page[4096] = {0};
    CHECK(wg_ctx_analytics_json_page(file_ctx, 0, 1, -1, multi_page, sizeof(multi_page)) == 0,
          "analytics page for stopped multi-peer ctx");
    CHECK(strstr(multi_page, "\"total_peers\":2") != NULL, "multi-peer count");
    wg_ctx_free(file_ctx);
    unlink(conf_path);

    /* Duplicate peer key in a config file must be rejected. */
    char dup_path[] = "/tmp/wg-capi-dup-XXXXXX";
    int fd2 = mkstemp(dup_path);
    CHECK(fd2 >= 0, "mkstemp duplicate config");
    FILE *cf2 = fdopen(fd2, "w");
    CHECK(cf2 != NULL, "fdopen duplicate config");
    fprintf(cf2, "[Interface]\nPrivateKey=%s\nListen=127.0.0.1:0\n", priv);
    fprintf(cf2, "[Peer]\nPublicKey=%s\nAllowedIPs=10.99.0.1/32\n", pub);
    fprintf(cf2, "[Peer]\nPublicKey=%s\nAllowedIPs=10.99.0.2/32\n", pub);
    fclose(cf2);
    CHECK(wg_ctx_new_from_file(dup_path, NULL, 0) == NULL, "duplicate peer in config rejected");
    unlink(dup_path);
    CHECK(wg_ctx_new_from_file("/definitely/not/here.conf", NULL, 0) == NULL,
          "missing config file rejected");
    CHECK(wg_last_error()[0] != '\0', "config error message");

    /* Optional successful runtime lifecycle, enabled where TUN creation is permitted. */
    const char *run_tun = getenv("WG_TEST_TUN");
    if (run_tun && run_tun[0] != '\0') {
        wg_config rt_cfg = cfg;
        rt_cfg.listen_addr = "127.0.0.1:0";
        rt_cfg.tun_name = "wgcapi0";
        wg_ctx *rt_ctx = wg_ctx_new(&rt_cfg);
        CHECK(rt_ctx != NULL, "runtime ctx_new");
        CHECK(wg_ctx_start(rt_ctx) == 0, "runtime start succeeds");
        CHECK(wg_ctx_start(rt_ctx) == -1, "double start is rejected");
        CHECK(strlen(wg_last_error()) > 0, "double start sets error");
        CHECK(wg_ctx_is_finished(rt_ctx) == 0, "runtime is running");
        CHECK(wg_ctx_is_ready(rt_ctx) == 1, "runtime is ready");
        wg_stats rt_stats = {0};
        CHECK(wg_ctx_stats(rt_ctx, &rt_stats) == 0, "runtime stats");
        CHECK(rt_stats.tx_packets == 0 && rt_stats.handshakes == 0, "idle runtime stats");
        char rt_analytics[4096] = {0};
        CHECK(wg_ctx_analytics_json(rt_ctx, rt_analytics, sizeof(rt_analytics)) == 0,
              "runtime analytics_json");
        CHECK(strstr(rt_analytics, "\"peers\"") != NULL &&
                  strstr(rt_analytics, "\"opened\":0") != NULL,
              "runtime analytics has peer entries");
        char rt_page[4096] = {0};
        CHECK(wg_ctx_analytics_json_page(rt_ctx, 0, 1, -1, rt_page, sizeof(rt_page)) == 0,
              "runtime analytics_json_page");
        CHECK(strstr(rt_page, "\"total_peers\":1") != NULL &&
                  strstr(rt_page, "\"limit\":1") != NULL,
              "runtime analytics page metadata");
        CHECK(wg_ctx_stop(rt_ctx) == 0, "runtime stop succeeds");
        char after_stop[4096] = {0};
        CHECK(wg_ctx_analytics_json(rt_ctx, after_stop, sizeof(after_stop)) == 0,
              "analytics_json after stop");
        CHECK(strstr(after_stop, "\"peers\"") != NULL &&
                  strstr(after_stop, "\"opened\":0") != NULL,
              "analytics retained after stop");
        wg_ctx_free(rt_ctx);
    }

    printf("C API smoke test OK\n");
    return 0;
}
