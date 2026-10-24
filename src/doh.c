#include <curl/curl.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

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


int doh_communication(char dns_query_buffer[], int dns_query_length, char *doh_url, int timeout_for_response, bool tls_cert_flag, char *doh_dns_response_buffer, int *doh_dns_response_length)  {


    UserData personal_data;

    CURL *curl = curl_easy_init();          //libcurl vsetky list functions

    if(curl) {
        CURLcode result_of_round;

        curl_easy_setopt(curl, CURLOPT_URL, doh_url);
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, dns_query_buffer);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, dns_query_length);

        struct curl_slist *sending_httpheader_list = NULL;

        sending_httpheader_list = curl_slist_append(sending_httpheader_list, "Content-Type: application/dns-message");        //zoznam stringov
        sending_httpheader_list = curl_slist_append(sending_httpheader_list, "Accept: application/dns-message");

        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, sending_httpheader_list);

        personal_data.doh_dns_response_buffer = doh_dns_response_buffer;
        personal_data.doh_dns_response_length = 0;

        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, process_doh_response);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &personal_data);

        curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_for_response);

        int tls_verify_host = 0;

        if (tls_cert_flag == true) {
            tls_verify_host = tls_cert_flag + 1;
        }

        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, tls_cert_flag);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, tls_verify_host);


        result_of_round = curl_easy_perform(curl);

        long response_code;
        int response_result = 1;


        if (result_of_round != CURLE_OK) {
            response_result = 1;

        } else {
            result_of_round = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response_code);

            if ((result_of_round == CURLE_OK) && (response_code >= 200 && response_code < 300) && personal_data.doh_dns_response_length >= 12) {
                response_result = 0;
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

    char dns_response_buffer_var[65535];
    int dns_response_length_var;

    ParalWorker *worker = (ParalWorker *)worker_data;

    uint8_t initial_id_high = worker->dns_query_buffer[0];
    uint8_t initial_id_low = worker->dns_query_buffer[1];

    uint16_t initial_id = ((initial_id_high << 8) | initial_id_low);

    worker->dns_query_buffer[0] = 0;        //id 0 for doh com
    worker->dns_query_buffer[1] = 0;


    int result_of_doh = doh_communication(worker->dns_query_buffer, worker->dns_query_length, worker->doh_url, worker->timeout_for_response, worker->tls_certificate_flag, doh_dns_response_buffer, &doh_dns_response_length);

    if (result_of_doh != 0) {

    }

    int udp_response_limit;

    int send_response_to_client = 0;

    int end_of_response_lenght;

    if (result_of_doh == 0) {

        uint8_t respcode_from_doh_resp = doh_dns_response_buffer[3] & 0x0F;

        if (worker->is_tcp_flag == true) {

            char tcp_response_buffer[2 + doh_dns_response_length];

            tcp_response_buffer[0] = (doh_dns_response_length >> 8) & 0x0F;
            tcp_response_buffer[1] = doh_dns_response_length & 0xFF;

            doh_dns_response_buffer[0] = (initial_id >> 8) & 0x0F;
            doh_dns_response_buffer[1] = initial_id & 0xFF;

            memcpy(tcp_response_buffer + 2, doh_dns_response_buffer, doh_dns_response_length);

            int send_response_receiving_amount = 0;

            while (send_response_receiving_amount < doh_dns_response_length + 2) {
                send_response_receiving_amount += send(worker->socket_fd, tcp_response_buffer + send_response_receiving_amount, 2 + doh_dns_response_length - send_response_receiving_amount, 0);

                if (send_response_receiving_amount == -1) {
                    //ERR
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

                    doh_dns_response_buffer[0] = (doh_dns_response_length << 8) & 0xFF;
                    doh_dns_response_buffer[1] = doh_dns_response_length & 0xFF;

                    send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, doh_dns_response_length, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                    if (send_response_to_client == -1) {
                        //ERR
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
                        //ERR
                    }

                }

            }
            else {  //bez edns

                udp_response_limit = 512;

                if (doh_dns_response_length <= udp_response_limit) {

                    doh_dns_response_buffer[0] = (initial_id >> 8) & 0xFF;
                    doh_dns_response_buffer[1] = initial_id & 0xFF;

                    send_response_to_client = sendto(worker->socket_fd, doh_dns_response_buffer, doh_dns_response_length, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                    if (send_response_to_client == -1) {
                        //ERR
                    }

                }
                else {      //truncated bez edns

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
                        //ERR
                    }

                }

            }
        }

        log_dns_query_for_client((struct sockaddr *)&worker->client_address, worker->qname, worker->qtype_full, "forwarded", respcode_from_doh_resp, worker->question_parsed, worker->qname_log_buffer, worker->qname_log_buffer_length);
    }
    else {

        dns_response_buffer_var[0] = (initial_id >> 8) & 0xFF;
        dns_response_buffer_var[1] = initial_id & 0xFF;

        dns_error_response(worker->dns_query_buffer, worker->dns_query_length, 2, worker->question_parsed, worker->qname_end_index, worker->opt_in_response_flag, worker->optional_record_type_flag, worker->optional_record_class, dns_response_buffer_var, &dns_response_length_var);

        if (worker->is_tcp_flag) {
            char tcp_response_buffer[2 + dns_response_length_var];

            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0x0F;
            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

            int send_error_response_receiving_amount = 0;

            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                send_error_response_receiving_amount += send(worker->socket_fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                if (send_error_response_receiving_amount == -1) {
                    //ERR
                }

            }
        }
        else {

            send_response_to_client = sendto(worker->socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

            if (send_response_to_client == -1) {
                //ERR
            }

        }

        log_dns_query_for_client((struct sockaddr *)&worker->client_address, worker->qname, worker->qtype_full, "forwarded", 2, worker->question_parsed, worker->qname_log_buffer, worker->qname_log_buffer_length);

    }

    free(worker->dns_query_buffer);
    free(worker);

    return NULL;
}
