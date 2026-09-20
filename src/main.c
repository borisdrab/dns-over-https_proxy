#include <stdlib.h>

#include "cli_params.h"

int main (int argc, char **argv) {

    ProgArgs args;

    args.doh_url = NULL;
    args.address = NULL;
    args.zone = NULL;
    args.blocklist = NULL;
    args.insecure = false;
    args.port = 53;
    args.timeout = 3;

    process_cli(argc, argv, &args);
    
}
