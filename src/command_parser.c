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

            printf("Help message: Expected format of the command is \"./isa-dnsproxy -u DOH_URL [-p PORT] [-a ADDRESS] [-z ZONEFILE]... [-b BLOCKLIST].... [-w TIMEOUT] [--insecure]\". Parameters in brackets are optional, zone file and blocklists can be specified multiple times in one command.\n");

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


    for (int index = 1; argc > index ; index++) {  

        if (strcmp(argv[index],"-u") == 0) {
            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing url value.\n");
                return EX_USAGE;

            }
            if (seen_u_param == true) {
                fprintf(stderr, "Invalid -u parameter can be used only once.\n");
                return EX_USAGE;
            }

            seen_u_param = true;

            int valid_doh_url_http = strncmp(argv[index+1], "http://", 7);
            int valid_doh_url_https = strncmp(argv[index+1], "https://", 8);


            if (valid_doh_url_http != 0 && valid_doh_url_https != 0) {
                fprintf(stderr, "Invalid url format.\n");
                return EX_USAGE;
            }

            if ((valid_doh_url_http == 0 && argv[index+1][7] == '\0') || (valid_doh_url_https == 0 && argv[index+1][8] == '\0')) {
                fprintf(stderr, "Invalid url missing hostname.\n");
                return EX_USAGE;
            }

            // hlbsia kontrola a coverage
        
            args->doh_url = argv[index+1];

            index++;
        }

        else if (strcmp(argv[index], "-p") == 0) {
            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing port value.\n");
                return EX_USAGE;
            }

            if (seen_p_param == true) {
                fprintf(stderr, "Invalid -p parameter can be used only once.\n");
                return EX_USAGE;
            }

            seen_p_param = true;

            // kontrola
            
            for (size_t jndex = 0; jndex < strlen(argv[index+1]); jndex++) {
                if (isdigit(argv[index + 1][jndex]) == 0) {
                    fprintf(stderr, "Invalid port contains not number values.\n");
                    return EX_USAGE;
                }
            }

            args->port = strtol(argv[index+1], NULL,10);

            if (args->port < 1 || args->port > 65535){
                fprintf(stderr, "Invalid port must be in range of 1 and 65535.\n");
                return EX_USAGE;
            }

            index++;
        }

        else if (strcmp(argv[index], "-a") == 0) {
            struct in_addr ipv4;
            struct in6_addr ipv6;

            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing ip address value.\n");
                return EX_USAGE;
            }

            if (seen_a_param == true) {
                fprintf(stderr, "Invalid -a parameter can be used only once.\n");
                return EX_USAGE;
            }

            int ipv4_res = inet_pton(AF_INET, argv[index+1], &ipv4);
            int ipv6_res = inet_pton(AF_INET6, argv[index+1], &ipv6);

            if (ipv4_res == 0 && ipv6_res == 0) {
                fprintf(stderr, "Invalid format of ipv4 or ipv6 address.\n");
                return EX_USAGE;
            }

            seen_a_param = true;

            args->address = argv[index+1];

            index++;
        }

        else if (strcmp(argv[index], "-w") == 0) {
            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing timeout value.\n");
                return EX_USAGE;
            }

            if (seen_w_param == true) {
                fprintf(stderr, "Invalid -w parameter can be used only once.\n");
                return EX_USAGE;
            }

            seen_w_param = true;

            for (size_t jndex = 0; jndex < strlen(argv[index+1]); jndex++) {
                if (isdigit(argv[index + 1][jndex]) == 0) {
                    fprintf(stderr, "Invalid timeout contains not number values.\n");
                    return EX_USAGE;
                }
            }

            args->timeout = strtol(argv[index+1], NULL, 10);

            if (args->timeout < 1 || args->timeout > 3600){
                fprintf(stderr,"Invalid timeout need to be in range 1 and 3600 seconds.\n");
                return EX_USAGE;
            }

            index++;
        }

        else if (strcmp(argv[index], "--insecure") == 0) {
        
            if (seen_i_param == true) {
                fprintf(stderr, "Invalid --insecure parameter can be used only once.\n");
                return EX_USAGE;
            }

            seen_i_param = true;

            args->insecure = true;
        }

        else if (strcmp(argv[index], "-z") == 0) {

            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing path to zone file.\n");
                return EX_USAGE;
            }

            char **zone_mem;

            zone_mem = realloc(args->zone, sizeof(char *) * (args->zone_count + 1));

            if (zone_mem == NULL) {
                fprintf(stderr, "Memory allocation error.\n");
                return EX_OSERR;
            } else {
                args->zone = zone_mem;
                args->zone[args->zone_count] = argv[index + 1];
                args->zone_count++;
            }

            index++;
        }

        else if (strcmp(argv[index], "-b") == 0) {

            if (argv[index+1] == NULL) {
                fprintf(stderr, "Invalid missing path to blocklist file.\n");
                return EX_USAGE;
            }

            char **blocklist_mem;

            blocklist_mem = realloc(args->blocklist, sizeof(char *) * (args->blocklist_count + 1));

            if (blocklist_mem == NULL) {
                fprintf(stderr, "Memory allocation error.\n");
                return EX_OSERR;
            } else {
                args->blocklist = blocklist_mem;
                args->blocklist[args->blocklist_count] = argv[index + 1];
                args->blocklist_count++;
            }

            index++;
        }

        else {
            fprintf(stderr, "Invalid parameter.\n");
            return EX_USAGE;
        }
    }

    if (seen_u_param == false) {
        fprintf(stderr, "Invalid missing manadatory url parameter (-u).\n");
        return EX_USAGE;
    }

    return 0;
}
