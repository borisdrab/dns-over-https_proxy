#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include <string.h>

#include <ctype.h>

#include "error_codes.h"
#include "cli_params.h"


int process_cli(int argc, char **argv, ProgArgs *args) {

    bool seen_u_param = false;
    bool seen_p_param = false;
    bool seen_a_param = false;
    bool seen_w_param = false;
    bool seen_i_param = false;

    for (int index = 1; argc > index ; index++) {  

        if (strcmp(argv[index], "-h") == 0 || strcmp(argv[index], "--help") == 0) {
            printf("Help message TBD");

            return 0;
        }

        if (strcmp(argv[index],"-u") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;

            }
            if (seen_u_param == true) {
                return EX_USAGE;
            }

            seen_u_param = true;

                //checknut duplic
        

            args->doh_url = argv[index+1];
        }

        if (strcmp(argv[index], "-p") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            if (seen_p_param == true) {
                return EX_USAGE;
            }

            seen_p_param = true;

            args->port = strtol(argv[index+1], NULL,10);

            // kontrola
            
            for (int jndex = 0; jndex < strlen(argv[index+1]); jndex++) {
                if (isdigit(argv[index + 1][jndex]) == 0) {
                    return EX_USAGE;
                }
            }

            if (args->port < 1 || args->port > 65535){
                return EX_USAGE;
            }
        }

        if (strcmp(argv[index], "-a") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            if (seen_a_param == true) {
                return EX_USAGE;
            }

            seen_a_param = true;

            args->address = argv[index+1];
        }

        if (strcmp(argv[index], "-w") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            if (seen_w_param == true) {
                return EX_USAGE;
            }

            seen_w_param = true;

            for (int jndex = 0; jndex < strlen(argv[index+1]); jndex++) {
                if (isdigit(argv[index + 1][jndex]) == 0) {
                    return EX_USAGE;
                }
            }

            args->timeout = strtol(argv[index+1], NULL, 10);

            if (args->timeout < 1 || args->timeout > 3600){
                return EX_USAGE;
            }
        }

        if (strcmp(argv[index], "--insecure") == 0) {
        
            if (seen_i_param == true) {
                return EX_USAGE;
            }

            seen_i_param = true;

            args->insecure = true;
        }
    }

return 0;

}
