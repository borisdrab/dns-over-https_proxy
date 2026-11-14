#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdlib.h>

#include "error_codes.h"
#include "hashtable.h"



int processing_file (char **cli_blocklist, int cli_blocklist_count, Hashtable *blocklist_hashtable) {

    for (int index = 0; index < cli_blocklist_count; index++) {
        FILE *txt_blocklist_file = fopen(cli_blocklist[index], "r");

        if (txt_blocklist_file == NULL) {
            fprintf(stderr, "%s:0: failed to open the blocklist file\n", cli_blocklist[index]);        //pozret presny format
            return EX_CONFIG;
        }

        char *file_content_buffer = NULL;
        size_t buffer_size = 0;

        int line_for_print_count = 0;

        while (getline(&file_content_buffer, &buffer_size, txt_blocklist_file) != -1) {
            char *hashtag_pointer = strchr(file_content_buffer, '#');

            line_for_print_count++;
            size_t file_content_lenght = strlen(file_content_buffer);

            char domain_sequence_buf[file_content_lenght+1];

            if (hashtag_pointer == NULL) {

                char * start_sequence_ptr2 = NULL;
                char * end_sequence_ptr2 = NULL;

               for (size_t jndex = 0; jndex < file_content_lenght; jndex++) {
                    if (isspace(file_content_buffer[jndex]) == 0) {
                        start_sequence_ptr2 = &file_content_buffer[jndex];

                         break;
                    }
                }

                for (int zndex = file_content_lenght-1; zndex >= 0; zndex--) {
                    if (isspace(file_content_buffer[zndex]) == false) {
                        end_sequence_ptr2 = &file_content_buffer[zndex];

                        break;
                    }
                }

                if (start_sequence_ptr2 == NULL && end_sequence_ptr2 == NULL) {
                    continue;       //whitespaces
                }

                ptrdiff_t domain_lenght2 = end_sequence_ptr2 - start_sequence_ptr2 + 1;

                memcpy(domain_sequence_buf, start_sequence_ptr2, domain_lenght2);
                domain_sequence_buf[domain_lenght2] = '\0';

                
            } 
            else {
                //poriesit edge case ked su same whitespacey

                ptrdiff_t trimmed_buf_length = hashtag_pointer - file_content_buffer;

                char trimmed_buf[trimmed_buf_length+1];
                memcpy(trimmed_buf, file_content_buffer, trimmed_buf_length);
                trimmed_buf[trimmed_buf_length] = '\0';

                char *start_sequence_ptr = NULL;
                char *end_sequence_ptr = NULL;

                for (int jndex = 0; jndex < trimmed_buf_length; jndex++) {
                    if (isspace(trimmed_buf[jndex]) == false) {
                        start_sequence_ptr = &trimmed_buf[jndex];

                         break;
                    }
                }

                
                for (int zndex = trimmed_buf_length-1; zndex >= 0; zndex--) {
                    if (isspace(trimmed_buf[zndex]) == false) {
                        end_sequence_ptr = &trimmed_buf[zndex];

                        break;
                    }

                }

                if (start_sequence_ptr == NULL && end_sequence_ptr == NULL) {
                    continue;           //whitespaces
                }

                ptrdiff_t domain_length = end_sequence_ptr - start_sequence_ptr + 1;

                memcpy(domain_sequence_buf, start_sequence_ptr, domain_length);
                domain_sequence_buf[domain_length] = '\0';

            } 


            bool first_token_flag = true;

                int start_token_index = 0;
                int token_buffer_length;


                //int token_length;

                for (size_t kndex = 0; kndex <= strlen(domain_sequence_buf); kndex++) {

                    if ((isspace(domain_sequence_buf[kndex]) != 0 || domain_sequence_buf[kndex] == '\0')) {
                        
                        token_buffer_length = kndex - start_token_index;

                        if (token_buffer_length == 0) {             //viac whitespaces za sebou
                            start_token_index = kndex + 1;

                            continue;
                        }

                        char token[token_buffer_length + 1];
                        token[token_buffer_length] = '\0';

                        char *token_start_pointer = domain_sequence_buf + start_token_index;

                        memcpy(token, token_start_pointer, token_buffer_length);

                        start_token_index = kndex + 1;

                        for (int endex = 0; endex < token_buffer_length; endex++){
                            token[endex] = tolower((unsigned char)token[endex]);        //(unsigned char) rada od isa bota
                        } 

                        if (first_token_flag == true) {
                            char *reuslt_of_first_token = strchr(token, ':');

                            if (reuslt_of_first_token != NULL) {
                                first_token_flag = false;
                                continue;
                            }
                        }

                        int token_counting_elems = 0;


                        if (strcmp(token, "localhost") == 0) {
                                first_token_flag = false;
                                continue;
                        }
                        if (strcmp(token, "localhost.localdomain") == 0) {
                            continue;
                        }
                        if (strcmp(token, "local") == 0) {
                            continue;
                        }
                        if (strcmp(token, "broadcasthost") == 0) {
                        continue;
                        }
                        if (strcmp(token, "ip6-localhost") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-loopback") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-localnet") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-loopback") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-localnet") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-mcastprefix") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-allnodes") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-allrouters") == 0) {
                            continue;
                        }
                        if (strcmp(token, "ip6-allhosts") == 0) {
                            continue;
                        }

                        for (int bndex = 0; bndex < token_buffer_length; bndex++) {
                            if (isdigit(token[bndex]) !=  0 || token[bndex] == '.') {
                                token_counting_elems++;

                            }
                        }

                        if (token_counting_elems == token_buffer_length) {
                            first_token_flag = false;
                            continue;
                        }

                        first_token_flag = false;

                        int number_of_labels = 0;
                        int length_of_label = 0;

                        if (first_token_flag == true && token_counting_elems == token_buffer_length) {      //kontrola ci je prvy token ipv4 addr
                            first_token_flag = false;

                            continue;
                        }
                        
                        if (token_buffer_length <= 253 || (token_buffer_length == 254 && token[token_buffer_length - 1] == '.')) {

                            for (int whole_domain_name_index = 0; whole_domain_name_index < token_buffer_length; whole_domain_name_index++) {
                                if (token[whole_domain_name_index] == '.') {

                                    if (token[whole_domain_name_index] == '.' && whole_domain_name_index == token_buffer_length - 1) {
                                        //OK

                                        if (length_of_label == 0) {
                                            free(file_content_buffer);
                                            fclose(txt_blocklist_file);
                                            fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                                            return EX_CONFIG;
                                        }

                                        break;
                                    }

                                    if (number_of_labels < 126) {
                                        number_of_labels++;

                                        if (length_of_label == 0) {

                                            free(file_content_buffer);
                                            fclose(txt_blocklist_file);
                                            fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                                            return EX_CONFIG;
                                        }
                                        length_of_label = 0;

                                    } else {

                                        free(file_content_buffer);
                                        fclose(txt_blocklist_file);
                                        fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                                        return EX_CONFIG;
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
                                            fclose(txt_blocklist_file);
                                            fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                                            return EX_CONFIG;
                                        }


                                    } else {

                                        free(file_content_buffer);
                                        fclose(txt_blocklist_file);
                                        fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                                        return EX_CONFIG;
                                    }
                                }
                            }

                            if (token_buffer_length > 0 && token[token_buffer_length - 1] == '.') {
                                token[token_buffer_length - 1] = '\0';
                            }

                             hashtable_set(blocklist_hashtable, token);

                        }
                        else {

                            free(file_content_buffer);
                            fclose(txt_blocklist_file);
                            fprintf(stderr, "%s:%d: Not valid domain name\n", cli_blocklist[index], line_for_print_count);
                            return EX_CONFIG;
                        }
                    }

                    continue;
                }
        }

        free(file_content_buffer);
        fclose(txt_blocklist_file);
    }

    return 0;
}

bool validation_blocking_domain_name( char *question_name, Hashtable * blocklist_hashtable) {

    //trailing dot case insensitive

    char question_name_tolower[256];
    
    for (size_t index = 0; index < strlen(question_name); index++) {
        question_name_tolower[index] = tolower(question_name[index]);
    }

    question_name_tolower[strlen(question_name)] = '\0';

    if (question_name_tolower[strlen(question_name_tolower) - 1] == '.') {
        question_name_tolower[strlen(question_name_tolower) - 1] = '\0';
    }

    bool whole_domain_name_match = hashtable_get(blocklist_hashtable, question_name_tolower);

    if (whole_domain_name_match == true) {
        return true;
    }
    else {
        int index = 0;

        char domain_name_reminder_buffer[256];      //zadokumentovat decision v readme 

        while(question_name_tolower[index] != '\0') {
            if (question_name_tolower[index] == '.') {
                strcpy(domain_name_reminder_buffer, &question_name_tolower[index + 1]);
                
                bool sequential_domain_name_match = hashtable_get(blocklist_hashtable, domain_name_reminder_buffer);

                if (sequential_domain_name_match == true) {
                    return true;
                }
                
            }

            index++;
        }
    }

    return false;
}