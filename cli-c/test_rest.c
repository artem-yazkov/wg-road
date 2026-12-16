/* Focused unit test for the C REST helper layer. Compiled under ASan/UBSan
 * by harness/scripts/test-c-sanitizers.sh. Includes common.c directly so the
 * static REST/auth/token helpers can be exercised without starting a tunnel. */
#include "common.c"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int http_get(uint16_t port, const char *method, const char *path,
                    const char *token, char *out, size_t outsz) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return -1;
    }
    char req[1024];
    int n;
    if (token) {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
                     "Connection: close\r\n\r\n",
                     method, path, token);
    } else {
        n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                     method, path);
    }
    if (n < 0 || (size_t)n >= sizeof(req)) {
        close(fd);
        return -1;
    }
    if (send(fd, req, (size_t)n, 0) != n) {
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got + 1 < outsz) {
        ssize_t r = recv(fd, out + got, outsz - 1 - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
    }
    out[got] = '\0';
    close(fd);
    return 0;
}

static int contains(const char *haystack, const char *needle) {
    return haystack && strstr(haystack, needle) != NULL;
}

int main(void) {
    if (!token_equal("secret", "secret")) return 1;
    if (token_equal("secret", "secre")) return 2;
    if (token_equal("secret", "secret2")) return 3;
    if (!token_equal("", "")) return 4;
    if (token_equal(NULL, NULL)) return 5;
    if (token_equal(NULL, "x")) return 6;

    unsigned long v = 0;
    if (!parse_query_ulong("123", &v) || v != 123) return 7;
    if (parse_query_ulong("", &v)) return 8;
    if (parse_query_ulong("-1", &v)) return 9;
    if (parse_query_ulong("12x", &v)) return 10;
    if (parse_query_ulong(NULL, &v)) return 11;

    char path[] = "/tmp/wg-c-rest-token-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 12;
    if (write(fd, "  secret-token \n", 17) != 17) return 13;
    close(fd);
    if (chmod(path, 0644) != 0) return 14;
    if (read_token_file(path) != NULL) return 15;
    if (chmod(path, 0600) != 0) return 16;
    char *tok = read_token_file(path);
    if (!tok || strcmp(tok, "secret-token") != 0) return 17;
    free_token(tok);
    unlink(path);

    struct rest_ctx rc = {.ctx = NULL, .token = "secret"};
    int port = 20000 + (int)(getpid() % 20000);
    char listen_addr[64];
    snprintf(listen_addr, sizeof(listen_addr), "127.0.0.1:%d", port);
    struct MHD_Daemon *d = start_rest_api(listen_addr, &rc, 0);
    if (!d) return 18;

    char resp[8192];
    if (http_get((uint16_t)port, "GET", "/health", NULL, resp, sizeof(resp)) != 0) return 19;
    if (!contains(resp, " 401 ")) return 20;
    if (http_get((uint16_t)port, "GET", "/health", "wrong", resp, sizeof(resp)) != 0) return 21;
    if (!contains(resp, " 401 ")) return 22;
    if (http_get((uint16_t)port, "GET", "/health", "secret", resp, sizeof(resp)) != 0) return 23;
    if (!contains(resp, " 200 ") || !contains(resp, "{\"status\":\"ok\"}")) return 24;
    if (http_get((uint16_t)port, "GET", "/ready", "secret", resp, sizeof(resp)) != 0) return 25;
    if (!contains(resp, " 503 ") || !contains(resp, "not ready")) return 26;
    if (http_get((uint16_t)port, "GET", "/analytics", "secret", resp, sizeof(resp)) != 0) return 27;
    if (!contains(resp, " 500 ")) return 28;
    if (http_get((uint16_t)port, "GET", "/prometheus", "secret", resp, sizeof(resp)) != 0) return 29;
    if (!contains(resp, " 500 ")) return 30;
    if (http_get((uint16_t)port, "GET", "/missing", "secret", resp, sizeof(resp)) != 0) return 31;
    if (!contains(resp, " 404 ")) return 32;
    if (http_get((uint16_t)port, "POST", "/analytics", "secret", resp, sizeof(resp)) != 0) return 33;
    if (!contains(resp, " 405 ")) return 34;

    MHD_stop_daemon(d);

    /* Non-loopback plain-HTTP bind must be rejected unless explicitly allowed. */
    int port2 = port + 1;
    char listen_any[64];
    snprintf(listen_any, sizeof(listen_any), "0.0.0.0:%d", port2);
    if (start_rest_api(listen_any, &rc, 0) != NULL) return 35;
    struct MHD_Daemon *d_any = start_rest_api(listen_any, &rc, 1);
    if (!d_any) return 36;
    MHD_stop_daemon(d_any);

    printf("C REST handler test OK\n");
    return 0;
}
