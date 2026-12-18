#ifndef WG_C_CLI_COMMON_H
#define WG_C_CLI_COMMON_H

#include <signal.h>
#include <stdint.h>
#include <stdio.h>

typedef struct cli_opts {
    char *private_key;
    char *peer_public_key;
    char *preshared_key;
    char *endpoint;
    char *listen;
    char *tun;
    char *allowed_ips;
    char *config;
    char *address;
    char *address6;
    char *dns;
    char *uapi;
    char *rest;
    char *rest_token;
    char *rest_token_file;
    int rest_allow_non_loopback;
    int mtu;
    int persistent_keepalive;
    unsigned int workers;
    int under_load;
    /* 1 = enabled, -1 = explicitly disabled, 0 = default (enabled). */
    int auto_under_load;
    int auto_under_load_set;
    int redirect_gateway;
    int gateway;
    int print_stats;
    int help;
    int genkey;
} cli_opts;

void cli_opts_free(cli_opts *o);
int cli_parse_args(int argc, char **argv, int is_client, cli_opts *o);
void cli_print_usage(const char *prog, int is_client, FILE *out);

/* Runs the tunnel until SIGINT/SIGTERM. Returns process exit code. */
int cli_run_tunnel(int is_client, const cli_opts *o);

#endif
