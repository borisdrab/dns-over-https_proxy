/**libcurl usage inspired by official documentation:
 * https://curl.se/libcurl/c/allfuncs.html
 * https://curl.se/libcurl/c/curl_easy_setopt.html
 */

#include <curl/curl.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#include "communication.h"
#include "logging.h"


typedef struct {
    char *doh_dns_response_buffer;
    int doh_dns_response_length;

} UserData;



static size_t process_doh_response(char *piece_of_data, size_t size_of_element, size_t num_of_elem, void *user_data) {

    UserData *data = (UserData *)user_data; //cast

    int received_bytes = size_of_element * num_of_elem;

    if (received_bytes + data->doh_dns_response_length <= 65535) { 

        memcpy(data->doh_dns_response_buffer + data->doh_dns_response_length,piece_of_data, received_bytes);

        data->doh_dns_response_length += received_bytes;

        return received_bytes;

    }
    return 0;
    
}


int doh_communication(char dns_query_buffer[], int dns_query_length, char *doh_url, int timeout_for_response, bool tls_cert_flag, char *doh_dns_response_buffer, int *doh_dns_response_length, char *qname_query_buffer, uint16_t qtype_query, uint16_t qclass_query)  {


    UserData personal_data;

    CURL *curl = curl_easy_init();

    if(curl) {
        CURLcode result_of_round;

        //configure doh request
        curl_easy_setopt(curl, CURLOPT_URL, doh_url);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, (char *)dns_query_buffer);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)dns_query_length);

        //header
        struct curl_slist *sending_httpheader_list = NULL;

        sending_httpheader_list = curl_slist_append(sending_httpheader_list, "Content-Type: application/dns-message");
        sending_httpheader_list = curl_slist_append(sending_httpheader_list, "Accept: application/dns-message");

        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, sending_httpheader_list);

        //response
        personal_data.doh_dns_response_buffer = doh_dns_response_buffer;
        personal_data.doh_dns_response_length = 0;

        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, process_doh_response);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &personal_data);

        curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout_for_response);

        int tls_verify_host = 0;

        if (tls_cert_flag == true) {
            tls_verify_host = tls_cert_flag + 1;

            char *certificat_authority = getenv("SSL_CERT_FILE");

            if (certificat_authority != NULL && certificat_authority[0] != '\0') {
                curl_easy_setopt(curl, CURLOPT_CAINFO, certificat_authority);
            }
        }

        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, (long)tls_cert_flag);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, (long)tls_verify_host);


        result_of_round = curl_easy_perform(curl);
        

        long response_code = 0;
        int response_result = 1;


        if (result_of_round != CURLE_OK) {
            response_result = 1;

        } else {
            result_of_round = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);

            if ((result_of_round == CURLE_OK) && (response_code >= 200 && response_code < 300) && personal_data.doh_dns_response_length >= 12) {
                response_result = 0;
            }

            if (response_result == 0) {

                if ((doh_dns_response_buffer[2] & 0x80) == 0) {
                    response_result = 1;

                }

                uint8_t abstrahing_opcode = (doh_dns_response_buffer[2] & 0x78);

                if (abstrahing_opcode != 0) {
                    response_result = 1;
                }

                uint16_t abstrahing_qdcount = (doh_dns_response_buffer[4] << 8) | doh_dns_response_buffer[5];

                if (abstrahing_qdcount != 1) {
                    response_result = 1;
                }

                int qname_index = 12;
                int qname_index_write=0;
                int qname_end_index = 0;

                char qname_doh_response[256];
                uint16_t qtype_doh_response;
                uint16_t qclass_doh_response;

                int label_remaining_count_doh_response = 0;

                while (qname_index < personal_data.doh_dns_response_length) {
                    if (personal_data.doh_dns_response_buffer[qname_index] == 0) {
                        qname_index++;

                        break;                
                    }
                    
                    if (qname_index + 1 >= personal_data.doh_dns_response_length) {
                        response_result = 1;
                        break;
                    }

                    else if ((((personal_data.doh_dns_response_buffer[qname_index] << 8) | personal_data.doh_dns_response_buffer[qname_index + 1]) >> 14) == 3){        
                        response_result = 1;
                        break;
                    
                    }
                    else {
                        label_remaining_count_doh_response = personal_data.doh_dns_response_buffer[qname_index];

                        qname_index++;

                        if (qname_index + label_remaining_count_doh_response < personal_data.doh_dns_response_length) {
                            if ((size_t)label_remaining_count_doh_response + qname_index_write < sizeof(qname_doh_response)) {
                                for (; label_remaining_count_doh_response != 0; label_remaining_count_doh_response--) {
                                    qname_doh_response[qname_index_write] = tolower((unsigned char)personal_data.doh_dns_response_buffer[qname_index]);

                                    qname_index_write++;
                                    
                                    qname_index++;
                                
                                }
                            }
                            else {
                                response_result = 1;
                                break;
                            }
                        }
                        else {
                            response_result = 1;
                            break;
                        }

                        if (qname_index < personal_data.doh_dns_response_length) {
                            if (label_remaining_count_doh_response == 0 && personal_data.doh_dns_response_buffer[qname_index] == '\0') {
                                //pass
                            }
                            else {
                                if ((size_t)qname_index_write + 1 < sizeof(qname_doh_response)) {
                                    qname_doh_response[qname_index_write] = '.';

                                    qname_index_write++;
                                }
                                else {
                                    response_result = 1;
                                    break;
                                }
                            }
                        }

                        qname_doh_response[qname_index_write] = '\0'; 
                    }

                }

                if(response_result == 0) {
                    for (int index = 0; qname_query_buffer[index] != '\0'; index++) {
                        qname_query_buffer[index] = tolower((unsigned char)qname_query_buffer[index]);
                    }

                    if (strcmp(qname_query_buffer, qname_doh_response) != 0) {
                        response_result = 1;
                    }


                    if (qname_index + 4 <= personal_data.doh_dns_response_length) {
                        qname_end_index = qname_index;

                        qtype_doh_response = ((doh_dns_response_buffer[qname_end_index] << 8) | doh_dns_response_buffer[qname_end_index+1]);

                        qclass_doh_response = ((doh_dns_response_buffer[qname_end_index+2] << 8) | doh_dns_response_buffer[qname_end_index+ 3]);

                        if (qtype_doh_response != qtype_query || qclass_doh_response != qclass_query) {
                            response_result = 1;
                        }
                    }
                    else {
                        response_result = 1;
                    }
                }
            }
        }

        curl_easy_cleanup(curl);

        *doh_dns_response_length = personal_data.doh_dns_response_length;

        curl_slist_free_all(sending_httpheader_list);

        return response_result;

    }

    if (curl == NULL) {
        return 1;
    }

    return 0;

}


void *doh_worker(void *worker_data) {

    char doh_dns_response_buffer[65535];
    int doh_dns_response_length;

    int send_response_to_client = 0;

    char dns_response_buffer_var[65535];
    int dns_response_length_var;

    ParalWorker *worker = (ParalWorker *)worker_data;

    uint8_t initial_id_high = worker->dns_query_buffer[0];
    uint8_t initial_id_low = worker->dns_query_buffer[1];

    uint16_t initial_id = ((initial_id_high << 8) | initial_id_low);

    worker->dns_query_buffer[0] = 0;        //id 0 pre doh com
    worker->dns_query_buffer[1] = 0;


    int result_of_doh = doh_communication(worker->dns_query_buffer, worker->dns_query_length, worker->doh_url, worker->timeout_for_response, worker->tls_certificate_flag, doh_dns_response_buffer, &doh_dns_response_length, worker->qname, worker->qtype_full, worker->qclass_full);

    int udp_response_limit;

    int end_of_response_lenght;

    
    if ( worker_response_taken(worker) == 1) {

        if (result_of_doh == 0) {

            uint8_t respcode_from_doh_resp = doh_dns_response_buffer[3] & 0x0F;

            if (worker->is_tcp_flag == true) {

                char tcp_response_buffer[2 + doh_dns_response_length];

                tcp_response_buffer[0] = (doh_dns_response_length >> 8) & 0xFF;
                tcp_response_buffer[1] = doh_dns_response_length & 0xFF;

                doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;
                doh_dns_response_buffer[1] = initial_id & 0xFF;

                memcpy(tcp_response_buffer + 2, doh_dns_response_buffer, doh_dns_response_length);

                int send_response_receiving_amount = 0;

                while (send_response_receiving_amount < doh_dns_response_length + 2) {
                    int previous_amount = send_response_receiving_amount;

                    send_response_receiving_amount += send(worker->socket_fd, tcp_response_buffer + send_response_receiving_amount, 2 + doh_dns_response_length - send_response_receiving_amount, 0);

                    if (send_response_receiving_amount <= previous_amount ) {
                        fprintf(stderr, "tcp response failed to send.\n");

                        break;
                    }
                }
            }
            else { 

                if (worker->opt_in_response_flag == true){
                    udp_response_limit = worker->optional_record_class;

                    if (udp_response_limit < 512) {
                        udp_response_limit = 512;
                    }
                    else if (udp_response_limit > 1232) {
                        udp_response_limit = 1232;

                    }

                    if (doh_dns_response_length <= udp_response_limit) {

                        doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;
                        doh_dns_response_buffer[1] = initial_id & 0xFF;

                        send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, doh_dns_response_length, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                        if (send_response_to_client == -1) {
                            fprintf(stderr, "udp sending response to client failed.\n");
                        }


                    } else if (doh_dns_response_length > udp_response_limit) {

                        uint8_t qr_for_response = 0x80;
                        uint8_t opcode_for_response = worker->dns_query_buffer[2] & 0x78;
                        uint8_t rd_for_repsonse = worker->dns_query_buffer[2] & 0x01;

                        uint8_t cd_for_response = worker->dns_query_buffer[3] & 0x10;
                        uint8_t ra_for_response = 0x80;
                        uint8_t ad_for_response = worker->dns_query_buffer[3] & 0x00;
                        uint8_t z_for_response = worker->dns_query_buffer[3] & 0x00;

                        doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;     //ID
                        doh_dns_response_buffer[1] = initial_id & 0xFF;

                        doh_dns_response_buffer[2] = qr_for_response | opcode_for_response | rd_for_repsonse;
                        doh_dns_response_buffer[2] = doh_dns_response_buffer[2] | 0x02;     //TC

                        doh_dns_response_buffer[3] = cd_for_response | ra_for_response | ad_for_response | z_for_response | respcode_from_doh_resp;

                        doh_dns_response_buffer[4] = 0x00;
                        doh_dns_response_buffer[5] = 0x01;

                        doh_dns_response_buffer[6] = 0x00;      //ANCOUNT
                        doh_dns_response_buffer[7] = 0x00;

                        doh_dns_response_buffer[8] = 0x00;      //NSCOUNT
                        doh_dns_response_buffer[9] = 0x00;

                        doh_dns_response_buffer[10] = 0x00;     //ARCOUNT
                        doh_dns_response_buffer[11] = 0x01;

                        for (int index = 12; index < worker->qname_end_index + 1; index++) {                               //QNAME
                            doh_dns_response_buffer[index] = worker->dns_query_buffer[index];
                        }

                        doh_dns_response_buffer[worker->qname_end_index + 1] = worker->dns_query_buffer[worker->qname_end_index + 1];    //QTYPE
                        doh_dns_response_buffer[worker->qname_end_index + 2] = worker->dns_query_buffer[worker->qname_end_index + 2];

                        doh_dns_response_buffer[worker->qname_end_index + 3] = worker->dns_query_buffer[worker->qname_end_index + 3];    //QCLASS
                        doh_dns_response_buffer[worker->qname_end_index + 4] = worker->dns_query_buffer[worker->qname_end_index + 4];

                        //Record
                        doh_dns_response_buffer[worker->qname_end_index + 5] = 0x00;

                        doh_dns_response_buffer[worker->qname_end_index + 6] = 0x00;
                        doh_dns_response_buffer[worker->qname_end_index + 7] = 0x29;

                        doh_dns_response_buffer[worker->qname_end_index + 8] = 0x04;
                        doh_dns_response_buffer[worker->qname_end_index + 9] = 0xD2;

                        doh_dns_response_buffer[worker->qname_end_index + 10] = 0x00;
                        doh_dns_response_buffer[worker->qname_end_index + 11] = 0x00;
                        doh_dns_response_buffer[worker->qname_end_index + 12] = 0x00;
                        doh_dns_response_buffer[worker->qname_end_index + 13] = 0x00;

                        doh_dns_response_buffer[worker->qname_end_index + 14] = 0x00;
                        doh_dns_response_buffer[worker->qname_end_index + 15] = 0x00;

                        end_of_response_lenght = worker->qname_end_index + 5 + 11;

                        send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, end_of_response_lenght, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                        if (send_response_to_client == -1) {
                            fprintf(stderr, "udp sending response to client failed.\n");
                        }

                    }
                }
                else {  //without edns

                    udp_response_limit = 512;

                    if (doh_dns_response_length <= udp_response_limit) {

                        doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;
                        doh_dns_response_buffer[1] = initial_id & 0xFF;

                        send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, doh_dns_response_length, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                        if (send_response_to_client == -1) {
                            fprintf(stderr, "udp sending response to client failed.\n");
                        }

                    }
                    else {      //truncated without edns

                        uint8_t qr_for_response = 0x80;
                        uint8_t opcode_for_response = worker->dns_query_buffer[2] & 0x78;
                        uint8_t rd_for_repsonse = worker->dns_query_buffer[2] & 0x01;

                        uint8_t cd_for_response = worker->dns_query_buffer[3] & 0x10;
                        uint8_t ra_for_response = 0x80;
                        uint8_t ad_for_response = worker->dns_query_buffer[3] & 0x00;
                        uint8_t z_for_response = worker->dns_query_buffer[3] & 0x00;

                        doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;     //ID
                        doh_dns_response_buffer[1] = initial_id & 0xFF;

                        doh_dns_response_buffer[2] = qr_for_response | opcode_for_response | rd_for_repsonse;
                        doh_dns_response_buffer[2] = doh_dns_response_buffer[2] | 0x02;     //TC

                        doh_dns_response_buffer[3] = cd_for_response | ra_for_response | ad_for_response | z_for_response | respcode_from_doh_resp;

                        doh_dns_response_buffer[4] = 0x00;
                        doh_dns_response_buffer[5] = 0x01;

                        doh_dns_response_buffer[6] = 0x00;      //ANCOUNT
                        doh_dns_response_buffer[7] = 0x00;

                        doh_dns_response_buffer[8] = 0x00;      //NSCOUNT
                        doh_dns_response_buffer[9] = 0x00;

                        doh_dns_response_buffer[10] = 0x00;     //ARCOUNT
                        doh_dns_response_buffer[11] = 0x00;

                        for (int index = 12; index < worker->qname_end_index + 1; index++) {                               //QNAME
                            doh_dns_response_buffer[index] = worker->dns_query_buffer[index];
                        }

                        doh_dns_response_buffer[worker->qname_end_index + 1] = worker->dns_query_buffer[worker->qname_end_index + 1];    //QTYPE
                        doh_dns_response_buffer[worker->qname_end_index + 2] = worker->dns_query_buffer[worker->qname_end_index + 2];

                        doh_dns_response_buffer[worker->qname_end_index + 3] = worker->dns_query_buffer[worker->qname_end_index + 3];    //QCLASS
                        doh_dns_response_buffer[worker->qname_end_index + 4] = worker->dns_query_buffer[worker->qname_end_index + 4];

                        end_of_response_lenght = worker->qname_end_index + 5;

                        send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, end_of_response_lenght, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                        if (send_response_to_client == -1) {
                            fprintf(stderr, "udp sending response to client failed.\n");
                        }
                    }
                }
            }

            log_dns_query_for_client((struct sockaddr *)&worker->client_address, worker->qname, worker->qtype_full, "forwarded", respcode_from_doh_resp, worker->question_parsed, worker->qname_log_buffer, worker->qname_log_buffer_length);
        }
        else {

            dns_error_response(worker->dns_query_buffer, 2, worker->question_parsed, worker->qname_end_index, worker->opt_in_response_flag, worker->optional_record_type_flag, worker->optional_record_class, dns_response_buffer_var, &dns_response_length_var);

            dns_response_buffer_var[0] = (initial_id >> 8) & 0xFF;
            dns_response_buffer_var[1] = initial_id & 0xFF;

            if (worker->is_tcp_flag) {
                char tcp_response_buffer[2 + dns_response_length_var];

                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                int send_error_response_receiving_amount = 0;

                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                    int previous_amount = send_error_response_receiving_amount;

                    send_error_response_receiving_amount += send(worker->socket_fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                    if (send_error_response_receiving_amount <= previous_amount) {
                        fprintf(stderr, "tcp response failed to send.\n");

                        break;
                    }

                }
            }
            else {

                send_response_to_client = sendto(worker->socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                if (send_response_to_client == -1) {
                    fprintf(stderr, "udp sending response to client failed.\n");
                }
            }

            log_dns_query_for_client((struct sockaddr *)&worker->client_address, worker->qname, worker->qtype_full, "forwarded", 2, worker->question_parsed, worker->qname_log_buffer, worker->qname_log_buffer_length);

        }
    }

    delete_actively_working_worker(worker->worker_index_in_arr);

    free(worker->dns_query_buffer);
    free(worker);

    return NULL;
}
