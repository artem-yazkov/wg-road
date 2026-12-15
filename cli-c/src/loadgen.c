#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stop_flag = 0;
static void on_sig(int s) { (void)s; stop_flag = 1; }

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void touch(const char *path) {
    FILE *f = fopen(path, "w");
    if (f) { fputs("ok", f); fclose(f); }
}

static int exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}


static int parse_ports(const char *spec, int *ports, int max_ports) {
    int n = 0;
    char *copy = strdup(spec);
    if (!copy) return 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok && n < max_ports; tok = strtok_r(NULL, ",", &save)) {
        int p = atoi(tok);
        if (p > 0 && p < 65536) ports[n++] = p;
    }
    free(copy);
    return n;
}

static int make_listener(int port, int backlog) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin = {0};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) { close(fd); return -1; }
    if (listen(fd, backlog) < 0) { close(fd); return -1; }
    return fd;
}

static int run_target(const char *ports_spec) {
    int ports[32];
    int nports = parse_ports(ports_spec, ports, 32);
    if (nports <= 0) { fprintf(stderr, "invalid ports: %s\n", ports_spec); return 2; }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) { perror("epoll_create1"); return 1; }
    for (int i = 0; i < nports; i++) {
        int lfd = make_listener(ports[i], 65535);
        if (lfd < 0) { perror("listen"); return 1; }
        struct epoll_event ev = { .events = EPOLLIN, .data.u64 = (uint64_t)lfd };
        epoll_ctl(ep, EPOLL_CTL_ADD, lfd, &ev);
    }
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    size_t cap = 65536, count = 0;
    long active = 0;
    int *accepted = malloc(cap * sizeof(int));
    if (!accepted) return 1;
    printf("load target listening on %s\n", ports_spec);
    fflush(stdout);
    struct epoll_event events[256];
    while (!stop_flag) {
        int n = epoll_wait(ep, events, 256, 200);
        if (n < 0) { if (errno == EINTR) continue; perror("epoll_wait"); break; }
        for (int i = 0; i < n; i++) {
            if ((events[i].data.u64 >> 63) == 0) {
                int lfd = (int)events[i].data.u64;
                for (;;) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) { if (errno == EAGAIN || errno == EWOULDBLOCK) break; if (errno == EINTR) continue; break; }
                    if (count == cap) {
                        cap *= 2;
                        int *nw = realloc(accepted, cap * sizeof(int));
                        if (!nw) { close(cfd); continue; }
                        accepted = nw;
                    }
                    size_t idx = count++;
                    accepted[idx] = cfd;
                    active++;
                    struct epoll_event ev = {
                        .events = EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR,
                        .data.u64 = (1ULL << 63) | (uint64_t)idx
                    };
                    epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &ev);
                    if (count % 10000 == 0) { printf("target accepted %zu active=%ld\n", count, active); fflush(stdout); }
                }
            } else {
                size_t idx = (size_t)(events[i].data.u64 & ~(1ULL << 63));
                if (idx >= count) continue;
                int cfd = accepted[idx];
                if (cfd < 0) continue;
                char buf[4096];
                int closed = 0;
                for (;;) {
                    ssize_t r = read(cfd, buf, sizeof(buf));
                    if (r > 0) continue;
                    if (r == 0) { closed = 1; break; }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    closed = 1;
                    break;
                }
                if (closed || (events[i].events & (EPOLLHUP | EPOLLERR | EPOLLRDHUP))) {
                    epoll_ctl(ep, EPOLL_CTL_DEL, cfd, NULL);
                    close(cfd);
                    accepted[idx] = -1;
                    active--;
                }
            }
        }
    }
    printf("target stats: accepted=%zu active=%ld\n", count, active);
    for (size_t i = 0; i < count; i++) if (accepted[i] >= 0) close(accepted[i]);
    free(accepted);
    return 0;
}

typedef struct {
    int fd;
    int state; /* 0 = not connected, 1 = connecting, 2 = open */
    int target_idx;
} Conn;

static int connect_one(Conn *c, struct sockaddr_in *addrs, int nports) {
    int idx = c->target_idx % nports;
    c->target_idx++;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int rc = connect(fd, (struct sockaddr *)&addrs[idx], sizeof(addrs[idx]));
    if (rc == 0) { c->fd = fd; c->state = 2; return 2; }
    if (errno == EINPROGRESS) { c->fd = fd; c->state = 1; return 1; }
    close(fd);
    c->fd = -1;
    c->state = 0;
    return 0;
}

static int run_client(const char *host, const char *ports_spec, long count,
                      const char *ready_file, const char *stop_file, const char *done_file) {
    int ports[32];
    int nports = parse_ports(ports_spec, ports, 32);
    if (nports <= 0 || count <= 0) return 2;
    struct sockaddr_in addrs[32];
    for (int i = 0; i < nports; i++) {
        memset(&addrs[i], 0, sizeof(addrs[i]));
        addrs[i].sin_family = AF_INET;
        addrs[i].sin_port = htons((uint16_t)ports[i]);
        if (inet_pton(AF_INET, host, &addrs[i].sin_addr) != 1) { fprintf(stderr, "bad host %s\n", host); return 2; }
    }
    Conn *conns = calloc((size_t)count, sizeof(Conn));
    if (!conns) { perror("calloc"); return 1; }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) { perror("epoll"); return 1; }
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    long opened = 0, connecting = 0, failed = 0;
    long long start = now_ms();

    for (long i = 0; i < count; i++) {
        conns[i].fd = -1;
        /* Distribute initial connections across all target ports; otherwise
         * every connection starts on the first port and burns through the
         * local ephemeral port range far too early. */
        conns[i].target_idx = (int)(i % nports);
        int st = 0;
        while (!stop_flag) {
            st = connect_one(&conns[i], addrs, nports);
            if (st != 0) break;
            usleep(100);
        }
        if (st == 2) { opened++; }
        else if (st == 1) {
            connecting++;
            struct epoll_event ev = { .events = EPOLLOUT | EPOLLERR | EPOLLHUP, .data.u32 = (uint32_t)i };
            epoll_ctl(ep, EPOLL_CTL_ADD, conns[i].fd, &ev);
        } else { failed++; }
        if ((i + 1) % 10000 == 0) {
            printf("client queued %ld/%ld (opened=%ld connecting=%ld failed=%ld)\n", i + 1, count, opened, connecting, failed);
            fflush(stdout);
        }
    }

    struct epoll_event events[4096];
    while (opened < count && !stop_flag) {
        int n = epoll_wait(ep, events, 4096, 200);
        if (n < 0) { if (errno == EINTR) continue; perror("epoll_wait"); break; }
        for (int i = 0; i < n; i++) {
            uint32_t idx = events[i].data.u32;
            Conn *c = &conns[idx];
            int err = 0;
            socklen_t len = sizeof(err);
            if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0) err = errno;
            if (err == 0) {
                opened++;
                connecting--;
                c->state = 2;
                epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL);
                if (opened % 10000 == 0) { printf("client opened %ld/%ld\n", opened, count); fflush(stdout); }
            } else {
                close(c->fd);
                c->fd = -1;
                c->state = 0;
                connecting--;
                int st = 0;
                for (int attempt = 0; attempt < 100 && !stop_flag; attempt++) {
                    st = connect_one(c, addrs, nports);
                    if (st == 2) { opened++; break; }
                    if (st == 1) {
                        connecting++;
                        struct epoll_event nev = { .events = EPOLLOUT | EPOLLERR | EPOLLHUP, .data.u32 = idx };
                        epoll_ctl(ep, EPOLL_CTL_ADD, c->fd, &nev);
                        break;
                    }
                    usleep(100);
                }
                if (st == 0) failed++;
            }
        }
    }
    if (opened != count) {
        fprintf(stderr, "client failed: opened=%ld/%ld failed=%ld\n", opened, count, failed);
        for (long i = 0; i < count; i++) if (conns[i].fd >= 0) close(conns[i].fd);
        return 1;
    }
    printf("client all %ld connections open in %.2fs; touching %s\n", count, (now_ms() - start) / 1000.0, ready_file);
    fflush(stdout);
    touch(ready_file);
    while (!stop_flag && !exists(stop_file)) usleep(50000);
    for (long i = 0; i < count; i++) if (conns[i].fd >= 0) close(conns[i].fd);
    usleep(200000);
    touch(done_file);
    printf("client closed %ld connections\n", count);
    free(conns);
    close(ep);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "target") == 0) {
        return run_target(argv[2]);
    }
    if (argc >= 8 && strcmp(argv[1], "client") == 0) {
        return run_client(argv[2], argv[3], atol(argv[4]), argv[5], argv[6], argv[7]);
    }
    fprintf(stderr, "usage:\n  %s target PORT1[,PORT2...]\n  %s client HOST PORTS COUNT READY STOP DONE\n", argv[0], argv[0]);
    return 2;
}
