#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <ctype.h>
#include <arpa/inet.h>

#include "hashtable.h"
#include "error_codes.h"
#include "zones.h"

int process_zonefile(char **cli_zone, int cli_zone_count, Hashtable *zone_hashtable) {
    (void)zone_hashtable;       //kvoli warningu

    //uint16_t class;

    ZoneEvidence zonevar;
    ZoneResRec record;

    
    for (int index = 0; index < cli_zone_count; index++) {
        FILE *txt_zone_file = fopen(cli_zone[index], "r");

        if (txt_zone_file == NULL) {
            fprintf(stderr, "<file>:<line>: <message>");        //pozret presny format
            return EX_CONFIG;
        }

        char *file_content_buffer = NULL;
        size_t buffer_size = 0;
        //char *token;

        bool origin_present = false;

        while(getline(&file_content_buffer, &buffer_size, txt_zone_file) != -1) {
            char *semicolon_pointer = strchr(file_content_buffer, ';');

            if (semicolon_pointer == NULL) {
                size_t file_content_lenght = strlen(file_content_buffer);

                //char * start_sequence_ptr2 = NULL;
                //char * end_sequence_ptr2 = NULL;

                int is_whitespace_separator = 0;
                bool previous_owner_flag = false;

                int start_of_token_index = 0;

                int token_length = 0;

                bool following_ttl_val = false;
                bool following_origin_val = false;
                bool next_token_after_origin_mighty = false;

                int length_of_label = 0;
                int number_of_labels = 0;


                for (size_t jndex = 0; jndex < file_content_lenght; jndex++) {
                    if (isspace(file_content_buffer[jndex]) == true && is_whitespace_separator == 0 && jndex == 0) {
                        previous_owner_flag = true;

                        is_whitespace_separator = 1;
                    }

                    if (isspace(file_content_buffer[jndex]) == false && previous_owner_flag == false && (is_whitespace_separator == 0 || is_whitespace_separator == 2)) {
                        zonevar.owner[jndex] = file_content_buffer[jndex];

                        is_whitespace_separator = 2;
                    }

                    if (isspace(file_content_buffer[jndex]) == true && is_whitespace_separator == 2) {
                        zonevar.owner[jndex] = '\0';

                        is_whitespace_separator = 101;
                    }

                    if (isspace(file_content_buffer[jndex]) == false && (is_whitespace_separator == 101 || is_whitespace_separator == 1)) {
                        start_of_token_index = jndex;

                        is_whitespace_separator = 201;

                        break;
                    }
                }

                int stage_of_parsing = 0;        
                int resourcedata_nested_index = 0; 
                
                bool class_is_present = false;
                bool time_to_live_is_present = false;


                for (size_t kndex = start_of_token_index; kndex <= strlen(file_content_buffer); kndex++) {
                    if (isspace(file_content_buffer[kndex]) == true || file_content_buffer[kndex] == '\0') {
                        token_length = kndex - start_of_token_index;

                        char token[token_length + 1];

                        memcpy(token, &file_content_buffer[start_of_token_index], token_length);

                        token[token_length] = '\0';

                        for (int transforming_index = 0; transforming_index < token_length; transforming_index++) {
                            token[transforming_index] = tolower(token[transforming_index]);
                        }

                        if (isgraph(token[0]) != 0 && next_token_after_origin_mighty == true) {
                            return EX_CONFIG;
                        }


                        if (strcmp(token, "$ttl") == 0) {
                            following_ttl_val = true;
                        }
                        else if (following_ttl_val == true) {
                            char *end_of_the_num_sequence_ptr;
                            int time_to_live_value = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (time_to_live_value < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                zonevar.time_to_live = time_to_live_value;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }

                            following_ttl_val = false;
                        }


                        if (strcmp(token, "$origin") == 0) {

                            if (origin_present == true) {
                                return EX_CONFIG;
                            }

                            following_origin_val = true;
                            origin_present = true;
                        }
                        else if(following_origin_val == true) {

                            if (token_length == 0) {
                                return EX_CONFIG;
                            }

                            if (token_length > 0 && token[token_length-1] == '.' && token_length <= 254) {

                                for (int whole_domain_name_index = 0; whole_domain_name_index < token_length; whole_domain_name_index++) {
                                    if (token[whole_domain_name_index] == '.') {

                                        if (token[whole_domain_name_index] == '.' && whole_domain_name_index == token_length - 1) {
                                            //OK

                                            if (length_of_label == 0) {
                                                free(file_content_buffer);
                                                fclose(txt_zone_file);
                                                return EX_CONFIG;
                                            }

                                            break;
                                        }

                                        if (number_of_labels < 126) {
                                            number_of_labels++;

                                            if (length_of_label == 0) {

                                                free(file_content_buffer);
                                                fclose(txt_zone_file);
                                                return EX_CONFIG;
                                                //printf(stderr, "<file>:<line>: <message>");
                                            }
                                            length_of_label = 0;

                                        } else {

                                            free(file_content_buffer);
                                            fclose(txt_zone_file);
                                            return EX_CONFIG;
                                            //printf(stderr, "<file>:<line>: <message>");
                                        }
                                    } 
                                    else {
                                        length_of_label++;

                                        if (length_of_label <= 63) {

                                            if (isalpha(token[whole_domain_name_index]) || isalnum(token[whole_domain_name_index]) || token[whole_domain_name_index] == '-' || token[whole_domain_name_index] == '_') {
                                                //OK
                                            }
                                            else {

                                                free(file_content_buffer);
                                                fclose(txt_zone_file);
                                                return EX_CONFIG;
                                                //printf(stderr, "<file>:<line>: <message>");
                                            }

                                        } else {

                                            free(file_content_buffer);
                                            fclose(txt_zone_file);
                                            return EX_CONFIG;
                                            //printf(stderr, "<file>:<line>: <message>");
                                        }
                                    }
                                }

                                //hashtable_set(zonelist_hashtable, token);

                            }
                            else {
                                free(file_content_buffer);
                                fclose(txt_zone_file);
                                return EX_CONFIG;
                                //printf(stderr, "<file>:<line>: <message>");
                            }

                            strcpy(zonevar.origin, token);

                            following_origin_val = false;
                            next_token_after_origin_mighty = true;
                        }
                        
                        start_of_token_index = kndex + 1;

                if (stage_of_parsing == 0) {        //optional
                    strcpy(record.owner, token);

                    stage_of_parsing = 1;
                }
                else if (stage_of_parsing == 1) {
                    if (strcmp(token, "in") == 0){
                        if (class_is_present == false) {
                            class_is_present = true;
                        }
                    }
                    else if (isdigit(token[0]) != 0) {
                        if (time_to_live_is_present == true) {
                            return EX_CONFIG;
                        }

                        char *end_of_the_num_sequence_ptr;
                        int time_to_live_value = strtol(token, &end_of_the_num_sequence_ptr, 10);

                        if (time_to_live_value < 0) {
                            return EX_CONFIG;
                        }

                        if (*end_of_the_num_sequence_ptr == '\0') {
                            record.time_to_live = time_to_live_value;
                        }
                        else {
                            //vypis
                            return EX_CONFIG;
                        }
                        time_to_live_is_present = true;

                        stage_of_parsing = 3;
                    }
                    else {
                        return EX_CONFIG;
                    }
                }

                else if (stage_of_parsing == 2) {       //optional
                    char *end_of_the_num_sequence_ptr;
                    int time_to_live_value = strtol(token, &end_of_the_num_sequence_ptr, 10);

                    if (time_to_live_value < 0) {
                        return EX_CONFIG;
                    }

                    if (*end_of_the_num_sequence_ptr == '\0') {
                        record.time_to_live = time_to_live_value;
                    }
                    else {
                        //vypis
                        return EX_CONFIG;
                    }

                    stage_of_parsing = 3;
                }

                else if (stage_of_parsing == 3) {   //optional
                    if (strcmp(token, "soa") == 0) {
                        strcpy(record.type, token);

                    }
                    else if (strcmp(token, "ns") == 0) {
                        strcpy(record.type, token);

                    }
                    else if (strcmp(token, "a") == 0) {
                        strcpy(record.type, token);

                    }
                    else if (strcmp(token, "cname") == 0) {
                        strcpy(record.type, token);

                    }
                    else if (strcmp(token, "aaaa") == 0) {
                        strcpy(record.type, token);

                    }
                    else if (strcmp(token, "mx") == 0) {
                        strcpy(record.type, token);

                    }

                    stage_of_parsing = 4;
                }

                else if (stage_of_parsing == 4) {

                    if (strcmp(record.type, "soa") == 0) {

                        if (resourcedata_nested_index == 0) {
                            strcpy(record.master_name, token);
                        }
                        else if (resourcedata_nested_index == 1) {
                            strcpy(record.responsible_name, token);
                        }
                        else if (resourcedata_nested_index == 2) {
                            char *end_of_the_num_sequence_ptr;
                            long seq_number_of_dns_zone = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (seq_number_of_dns_zone < 0) {       //rozširenejšia kontrol
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.serial_number = seq_number_of_dns_zone;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                        }
                        else if (resourcedata_nested_index == 3) {
                            char *end_of_the_num_sequence_ptr;
                            long interval_of_control = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (interval_of_control < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.refresh = interval_of_control;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                        }
                        else if (resourcedata_nested_index == 4){
                            char *end_of_the_num_sequence_ptr;
                            long interval_for_another_try = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (interval_for_another_try < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.retry = interval_for_another_try;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                        }
                        else if (resourcedata_nested_index == 5){
                            char *end_of_the_num_sequence_ptr;
                            long time_of_validity = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (time_of_validity < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.expire = time_of_validity;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                        }
                        else if (resourcedata_nested_index == 6){
                            char *end_of_the_num_sequence_ptr;
                            long negative_response_time = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (negative_response_time < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.minimum = negative_response_time;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                        }

                        resourcedata_nested_index++;

                        if (resourcedata_nested_index == 7) {
                            stage_of_parsing = 5;
                        }

                    }
                    else if (strcmp(record.type, "ns") == 0) {
                        strcpy(record.name_server_domain_name, token);
                        stage_of_parsing = 5;

                    }
                    else if (strcmp(record.type, "a") == 0) {
                        int converting_v4_ipaddr = inet_pton(AF_INET, token, &record.ipv4_address);

                        if (converting_v4_ipaddr != 1) {
                            return EX_CONFIG;
                        }

                        stage_of_parsing = 5;
                    }
                    else if (strcmp(record.type, "cname") == 0) {
                        strcpy(record.canonical_name, token);
                        stage_of_parsing = 5;

                    }
                    else if (strcmp(record.type, "aaaa") == 0) {
                        int converting_v6_ipaddr = inet_pton(AF_INET6, token, &record.ipv6_address);

                        if (converting_v6_ipaddr != 1) {
                            return EX_CONFIG;
                        }

                        stage_of_parsing = 5;
                    }
                    else if (strcmp(record.type, "mx") == 0) {
                        if (resourcedata_nested_index == 0) {
                            char *end_of_the_num_sequence_ptr;
                            int value_of_priority = strtol(token, &end_of_the_num_sequence_ptr, 10);

                            if (value_of_priority < 0) {
                                return EX_CONFIG;
                            }

                            if (*end_of_the_num_sequence_ptr == '\0') {
                                record.preference = value_of_priority;
                            }
                            else {
                                //vypis
                                return EX_CONFIG;
                            }
                            resourcedata_nested_index++;
                        }
                        else if (resourcedata_nested_index == 1) {
                            strcpy(record.exchange, token);
                        }

                        stage_of_parsing = 5;

                    }
                }
                    }
                }
            }
            else {

            }

        }

    }
    return 0;
}
