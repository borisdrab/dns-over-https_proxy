#include <stdlib.h>

#include "error_codes.h"
#include "cli_params.h"
#include "communication.h"


int main (int argc, char **argv) {

    ProgArgs args;

    args.doh_url = NULL;
    args.address = NULL;
    args.zone = NULL;
    args.blocklist = NULL;
    args.insecure = false;
    args.port = 53;
    args.timeout = 3;

    bool occurence_h_result = preprocess_cli(argc, argv);
    int result_of_cli = 0;

    if (occurence_h_result == false) {
        result_of_cli = process_cli(argc, argv, &args);
    }

    if (result_of_cli != 0) {
        return result_of_cli;
    }

    communicate(&args);

    return 0;
    
}
