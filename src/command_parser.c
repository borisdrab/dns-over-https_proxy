#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include <string.h>

#include <ctype.h>
#include <arpa/inet.h>

#include "error_codes.h"
#include "cli_params.h"

 bool preprocess_cli(int argc, char **argv) {

    bool occurrence_h = false;

    for (int index = 1; argc > index ; index++) { 
        if (strcmp(argv[index], "-h") == 0 || strcmp(argv[index], "--help") == 0) {
            occurrence_h = true;

            printf("Help message TBD\n");

            break;
        }
    }

    return occurrence_h;
 }

int process_cli(int argc, char **argv, ProgArgs *args) {

    bool seen_u_param = false;
    bool seen_p_param = false;
    bool seen_a_param = false;
    bool seen_w_param = false;
    bool seen_i_param = false;

    int zone_count = 0;
    //int blocklist_count = 0;

    for (int index = 1; argc > index ; index++) {  

        if (strcmp(argv[index],"-u") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;

            }
            if (seen_u_param == true) {
                return EX_USAGE;
            }

            seen_u_param = true;

            int valid_doh_url_http = strncmp(argv[index+1], "http://", 7);
            int valid_doh_url_https = strncmp(argv[index+1], "https://", 8);

            if (valid_doh_url_http != 0 && valid_doh_url_https != 0) {
                return EX_USAGE;
            }

            // hlbsia kontrola a coverage
        

            args->doh_url = argv[index+1];

            index++;
        }

        else if (strcmp(argv[index], "-p") == 0) {
            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            if (seen_p_param == true) {
                return EX_USAGE;
            }

            seen_p_param = true;

            // kontrola
            
            for (int jndex = 0; jndex < strlen(argv[index+1]); jndex++) {
                if (isdigit(argv[index + 1][jndex]) == 0) {
                    return EX_USAGE;
                }
            }

            args->port = strtol(argv[index+1], NULL,10);

            if (args->port < 1 || args->port > 65535){
                return EX_USAGE;
            }

            index++;
        }

        else if (strcmp(argv[index], "-a") == 0) {
            struct in_addr ipv4;
            struct in6_addr ipv6;

            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            if (seen_a_param == true) {
                return EX_USAGE;
            }

            int ipv4_res = inet_pton(AF_INET, argv[index+1], &ipv4);
            int ipv6_res = inet_pton(AF_INET6, argv[index+1], &ipv6);

            if (ipv4_res == 0 && ipv6_res == 0) {
                return EX_USAGE;
            }

            seen_a_param = true;

            args->address = argv[index+1];

            index++;
        }

        else if (strcmp(argv[index], "-w") == 0) {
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

            index++;
        }

        else if (strcmp(argv[index], "--insecure") == 0) {
        
            if (seen_i_param == true) {
                return EX_USAGE;
            }

            seen_i_param = true;

            args->insecure = true;
        }

        else if (strcmp(argv[index], "-z") == 0) {

            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            char **zone_mem;

            zone_mem = realloc(args->zone, sizeof(char *) * (zone_count + 1));

            if (zone_mem == NULL) {
                fprintf(stderr, "Memory allocation error.\n");
                //return ERR;
            } else {
                args->zone = zone_mem;
                args->zone[zone_count] = argv[index + 1];
                zone_count++;
            }

            index++;
        }

        else if (strcmp(argv[index], "-b") == 0) {

            if (argv[index+1] == NULL) {
                return EX_USAGE;
            }

            char **blocklist_mem;

            blocklist_mem = realloc(args->blocklist, sizeof(char *) * (args->blocklist_count + 1));

            if (blocklist_mem == NULL) {
                fprintf(stderr, "Memory allocation error.\n");
                // return ERR;
            } else {
                args->blocklist = blocklist_mem;
                args->blocklist[args->blocklist_count] = argv[index + 1];
                args->blocklist_count++;
            }

            index++;

        }

        else {
            return EX_USAGE;
        }

    }

    if (seen_u_param == false) {
        return EX_USAGE;
    }

    return 0;

}
