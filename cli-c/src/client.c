#include "common.h"

int main(int argc, char **argv) {
    cli_opts o;
    if (cli_parse_args(argc, argv, 1, &o) != 0) {
        cli_print_usage(argv[0], 1, stderr);
        cli_opts_free(&o);
        return 2;
    }
    if (o.help) {
        cli_print_usage(argv[0], 1, stdout);
        cli_opts_free(&o);
        return 0;
    }
    int rc = cli_run_tunnel(1, &o);
    cli_opts_free(&o);
    return rc;
}
