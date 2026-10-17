#include <stdlib.h>
#include <signal.h>

#include "error_codes.h"
#include "cli_params.h"
#include "communication.h"
#include "signal_util.h"
#include "hashtable.h"
#include "blocklist.h"

volatile sig_atomic_t shutdown_flag = 0;

void handle_signal_interrupt(int signumber) {
    if (signumber == SIGINT || signumber == SIGTERM) {
        shutdown_flag = 1;
    }
}

int main (int argc, char **argv) {

    ProgArgs args;

    args.doh_url = NULL;
    args.address = NULL;
    args.zone = NULL;
    args.blocklist = NULL;
    args.blocklist_count = 0;
    args.insecure = false;
    args.port = 53;
    args.timeout = 3;

    signal(SIGINT, handle_signal_interrupt);
    signal(SIGTERM, handle_signal_interrupt);

    bool occurence_h_result = preprocess_cli(argc, argv);
    int result_of_cli = 0;

    if (occurence_h_result == false) {
        result_of_cli = process_cli(argc, argv, &args);
    }

    if (result_of_cli != 0) {
        return result_of_cli;
    }


    Hashtable *blocklist_h_table = hashtable_inicialization();

    processing_file(args.blocklist, args.blocklist_count, blocklist_h_table);

    communicate(&args, blocklist_h_table);

    hashtable_free(blocklist_h_table);


    return 0;
    
}
