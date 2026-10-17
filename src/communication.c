#include <stdlib.h>
#include <stdio.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>


#include "error_codes.h"
#include "cli_params.h"
#include "signal_util.h"
#include "communication.h"
#include "blocklist.h"

void dns_error_response(char udp_message_buffer[], int received_udp_message_length, enum DnsResponseCode response_code, bool question_parsed, int qname_end_index, bool opt_in_response_flag, bool optional_record_type_flag, uint16_t optional_record_class, char dns_response_buffer_var[], int *dns_response_length_var) {

    uint8_t qr_for_response = 0x80;
    uint8_t opcode_for_response = udp_message_buffer[2] & 0x78;
    uint8_t rd_for_repsonse = udp_message_buffer[2] & 0x01;

    uint8_t cd_for_response = udp_message_buffer[3] & 0x10;
    uint8_t ra_for_response = 0x80;
    uint8_t ad_for_response = udp_message_buffer[3] & 0x00;
    uint8_t z_for_response = udp_message_buffer[3] & 0x00;

    //pripad ked local AA = 1


    int index;

    int udp_error_response_limit;
    int end_of_response_lenght;

    if (question_parsed == true) {
        for (index = 12; index < qname_end_index + 1; index++) {
            dns_response_buffer_var[index] = udp_message_buffer[index];
        }

        dns_response_buffer_var[4] = 0x00;
        dns_response_buffer_var[5] = 0x01;

        //QNAME copied

        dns_response_buffer_var[qname_end_index + 1] = udp_message_buffer[qname_end_index + 1];    //QTYPE
        dns_response_buffer_var[qname_end_index + 2] = udp_message_buffer[qname_end_index + 2];

        dns_response_buffer_var[qname_end_index + 3] = udp_message_buffer[qname_end_index + 3];    //QCLASS
        dns_response_buffer_var[qname_end_index + 4] = udp_message_buffer[qname_end_index + 4];
        

        if (opt_in_response_flag == true) {

            udp_error_response_limit = optional_record_class;

            if (udp_error_response_limit < 512) {
                udp_error_response_limit = 512;
            }
            else if (udp_error_response_limit > 1232) {
                udp_error_response_limit = 1232;

            }
            
            dns_response_buffer_var[10] = 0x00;     //ARCOUNT
            dns_response_buffer_var[11] = 0x01;

            //Record
            dns_response_buffer_var[index + 4] = 0x00;

            dns_response_buffer_var[index + 5] = 0x00;
            dns_response_buffer_var[index + 6] = 0x29;

            dns_response_buffer_var[index + 7] = 0x04;
            dns_response_buffer_var[index + 8] = 0xD2;

            dns_response_buffer_var[index + 9] = 0x00;
            dns_response_buffer_var[index + 10] = 0x00;
            dns_response_buffer_var[index + 11] = 0x00;
            dns_response_buffer_var[index + 12] = 0x00;

            dns_response_buffer_var[index + 13] = 0x00;
            dns_response_buffer_var[index + 14] = 0x00;

            end_of_response_lenght = qname_end_index + 5 + 11;

        }
        else {

        udp_error_response_limit = 512;

        dns_response_buffer_var[10] = 0;
        dns_response_buffer_var[11] = 0;

        end_of_response_lenght = qname_end_index + 5;

        }

    }
    else {
        uint16_t qdcount_for_response = (udp_message_buffer[4] << 8) & 0x00;

        dns_response_buffer_var[4] = 0x00;
        dns_response_buffer_var[5] = 0x00;

        dns_response_buffer_var[10] = 0x00;     //ARCOUNT
        dns_response_buffer_var[11] = 0x00;

        udp_error_response_limit = 512;
        end_of_response_lenght = 12;


    }

    //DNS Response
    dns_response_buffer_var[0] = udp_message_buffer[0];     //ID
    dns_response_buffer_var[1] = udp_message_buffer[1];

    dns_response_buffer_var[2] = qr_for_response | opcode_for_response | rd_for_repsonse;

    dns_response_buffer_var[3] = cd_for_response | ra_for_response | ad_for_response | z_for_response;

    //RCODE
    dns_response_buffer_var[3] = dns_response_buffer_var[3] & 0xF0;
    dns_response_buffer_var[3] = dns_response_buffer_var[3] | response_code;

    dns_response_buffer_var[6] = 0x00;      //ANCOUNT
    dns_response_buffer_var[7] = 0x00;

    dns_response_buffer_var[8] = 0x00;      //NSCOUNT
    dns_response_buffer_var[9] = 0x00;



    if (end_of_response_lenght > udp_error_response_limit) {
        
        dns_response_buffer_var[2] = dns_response_buffer_var[2] | 0x02;     //TC

        dns_response_buffer_var[6] = dns_response_buffer_var[6] & 0x00;
        dns_response_buffer_var[7] = dns_response_buffer_var[7] & 0x00;

        dns_response_buffer_var[8] = dns_response_buffer_var[8] & 0x00;
        dns_response_buffer_var[9] = dns_response_buffer_var[9] & 0x00;

    }

    *dns_response_length_var = end_of_response_lenght;
}

int optional_section_record_parser(char udp_message_buffer[], int received_udp_message_length, int optional_section_index, bool *optional_record_type_flag, uint16_t *optional_record_class) {
    int name_record_remaining_count = udp_message_buffer[optional_section_index];

    while (optional_section_index < received_udp_message_length) {
        if (udp_message_buffer[optional_section_index] == 0) {

            optional_section_index++;

            break;
                                    
        }

        else if ((((udp_message_buffer[optional_section_index] << 8) | udp_message_buffer[optional_section_index + 1]) >> 14) == 3){
                                        
            optional_section_index += 2;

            break;

                                    
        }
        else {
            name_record_remaining_count = udp_message_buffer[optional_section_index];

            optional_section_index = optional_section_index + name_record_remaining_count + 1;
        }
    }

    *optional_record_type_flag = (((udp_message_buffer[optional_section_index] << 8) | udp_message_buffer[optional_section_index + 1]) == 41);

    optional_section_index += 2;

    *optional_record_class = ((udp_message_buffer[optional_section_index] << 8 | udp_message_buffer[optional_section_index + 1]));

    optional_section_index += 6;    // CLASS + TTL

    uint16_t optional_record_rdlength = (((udp_message_buffer[optional_section_index] << 8) | udp_message_buffer[optional_section_index + 1]) | 0x00);


    int next_record_index = optional_section_index + 2 + optional_record_rdlength;
    
    return next_record_index;
                                
}

void cleanup_sockets_func(int tcp_socket, int udp_socket) {

    close(tcp_socket);
    close(udp_socket);

}


int communicate(ProgArgs *args, Hashtable *blocklist_hashtable) {

    if (args->address != NULL) {

        struct in_addr ipv4;
        struct in6_addr ipv6;

        if (inet_pton(AF_INET, args->address, &ipv4)) {

            int udp_v4_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
            int tcp_v4_socket_fd = socket(AF_INET, SOCK_STREAM, 0);

            if (udp_v4_socket_fd == -1 || tcp_v4_socket_fd == -1) {

                close(udp_v4_socket_fd);
                close(tcp_v4_socket_fd);

                return EX_UNAVAILABLE;
            }

            struct sockaddr_in bind_v4_addr;

            bind_v4_addr.sin_family = AF_INET;

            if (inet_pton(AF_INET, args->address, &ipv4) == 1) {
                bind_v4_addr.sin_addr = ipv4;
            }

            bind_v4_addr.sin_port = htons(args->port);

            int udp_v4_bind_res = bind(udp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
            if (udp_v4_bind_res == -1) {
                close (udp_v4_socket_fd);

                return EX_UNAVAILABLE;
            }

            int tcp_v4_bind_res = bind(tcp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
            if (tcp_v4_bind_res == -1) {
                close (tcp_v4_socket_fd);

                return EX_UNAVAILABLE;
            }

            int listen_tcp_v4_stage = listen(tcp_v4_socket_fd, 12);      //konštantu SOMAXCONN

            if (listen_tcp_v4_stage == -1) {
                close(tcp_v4_socket_fd);

                return EX_UNAVAILABLE;
            }

            struct pollfd socket_fds[2];

            socket_fds[0].fd = tcp_v4_socket_fd;
            socket_fds[0].events = POLLIN;
            socket_fds[0].revents = 0;

            socket_fds[1].fd = udp_v4_socket_fd;
            socket_fds[1].events = POLLIN;
            socket_fds[1].revents = 0;

            
            while (shutdown_flag == 0) {
                int poll_result = poll(socket_fds, 2, -1);

                struct sockaddr_in client_address;
                socklen_t client_addr_len = sizeof(client_address);

                if (poll_result == -1) {
                    if (shutdown_flag == 1) {
                        break;
                    }

                    cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
                    return EX_UNAVAILABLE;
                }

                if (socket_fds[0].revents & POLLIN) {
                    int client_fd = accept(tcp_v4_socket_fd, (struct sockaddr *)&client_address, &client_addr_len);

                    if (client_fd == -1) {
                        close(tcp_v4_socket_fd);

                        return EX_UNAVAILABLE;
                    }

                    char tcp_message_buffer[65536];


                    int received_tcp_message_length = recv(client_fd, &tcp_message_buffer, sizeof(tcp_message_buffer), 0);

                    if (received_tcp_message_length == -1 ) {
                        close(client_fd);

                        return EX_UNAVAILABLE;
                    }

                    if (received_tcp_message_length == 0 ) {
                        close(client_fd);

                    }
                }

                if (socket_fds[1].revents & POLLIN) {
                    struct sockaddr_in client_address;
                    socklen_t client_addr_len = sizeof(client_address);

                    char udp_message_buffer[65535];

                    int received_udp_message_length = recvfrom(udp_v4_socket_fd, udp_message_buffer, sizeof(udp_message_buffer), 0, (struct sockaddr*)&client_address, &client_addr_len);

                    bool opt_in_response_flag = false;

                    bool question_parsed = false;

                    int qname_index = 12;

                    int qname_end_index = qname_index;

                    bool optional_record_type_flag;

                    uint16_t optional_record_class;

                    char dns_response_buffer_var[999];         //size of the buff

                    int dns_response_length_var;


                    if (received_udp_message_length == -1) {
                        close(udp_v4_socket_fd);

                        return EX_UNAVAILABLE;
                    }

                    if (received_udp_message_length < 12) { 
                        continue;
                    } else {
                        if ((udp_message_buffer[2] & 0x80) != 0) {
                            continue;
                        }
                        if ((udp_message_buffer[2] & 0x78) != 0) {
                            dns_error_response(udp_message_buffer, received_udp_message_length, 4, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                                continue;
                            }

                            //end of query
                        }

                        uint16_t qdcount_high_shift = udp_message_buffer[4] << 8;
                        if ((qdcount_high_shift | udp_message_buffer[5]) != 1) {
                            //invalid -> FOR
                            continue;
                        }

                        uint16_t ancount_record_count = ((udp_message_buffer[6] << 8) | udp_message_buffer[7]);
                        uint16_t nscount_record_count = ((udp_message_buffer[8] << 8) | udp_message_buffer[9]);
                        uint16_t arcount_record_count = ((udp_message_buffer[10] << 8) | udp_message_buffer[11]);

                        int label_remaining_count;
                        int qname_index = 12;

                        char qname[256];
                        int qname_index_write = 0;

                        char qname_log_buffer[256];
                        int qname_log_buffer_length;

                        bool qname_error_flag = false;

                        while (qname_index < received_udp_message_length) {
                            if (udp_message_buffer[qname_index] == 0) {

                                
                                break;
                            
                            }
                            else {
                                label_remaining_count = udp_message_buffer[qname_index];        //covernut case ked signed char hod


                                qname_index++;

                                //malformed kontrola

                                if (qname_index + label_remaining_count < received_udp_message_length) {
                                    if (label_remaining_count + qname_index_write < sizeof(qname)) {
                                        for (; label_remaining_count != 0; label_remaining_count--) {
                                            qname[qname_index_write] = udp_message_buffer[qname_index];


                                            qname_index_write++;
                                            
                                            qname_index++;
                                        
                                        }
                                    }
                                    else {
                                        dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                        int send_eror_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                        if (send_eror_response == -1) {
                                            //ERR
                                        }

                                        qname_error_flag = true;
                                        break;
                                    }
                                }
                                else {
                                    dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                    int send_eror_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_eror_response == -1) {
                                        //ERR
                                    }

                                    qname_error_flag = true;
                                    break;
                                }
                            

                                if (qname_index < received_udp_message_length) {
                                    if (label_remaining_count == 0 && udp_message_buffer[qname_index] == '\0') {
                                        //PASS
                                    }
                                    else {
                                        if (qname_index_write + 1 < sizeof(qname)) {
                                            qname[qname_index_write] = '.';

                                            qname_index_write++;
                                        }
                                        else {      //Owerflow
                                            dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                            int send_eror_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                            if (send_eror_response == -1) {
                                                //ERR
                                            }
                                            
                                            qname_error_flag = true;
                                            break;
                                        }
                                    }
                                }
                                else {
                                    dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                    int send_eror_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_eror_response == -1) {
                                        //ERR
                                    }

                                    qname_error_flag = true;
                                    break;
                                }
                            }
                        }



                        if (qname_index >= received_udp_message_length){
                            dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            int send_eror_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_eror_response == -1) {
                                //ERR
                            }

                            continue;
                        }
                        else {
                            qname_end_index = qname_index;
                        }

                        question_parsed = true;

                        qname[qname_index_write] = '\0';

                        if (qname_end_index + 4 >= received_udp_message_length) {
                            dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }

                            continue;
                        }

                        int qtype_high_byte = qname_end_index + 1;
                        int qtype_low_byte = qname_end_index + 2;

                        int qclass_high_byte = qname_end_index + 3;
                        int qclass_low_byte = qname_end_index + 4;

                        uint16_t qtype_full = (udp_message_buffer[qtype_high_byte] << 8) | udp_message_buffer[qtype_low_byte];

                        uint16_t qclass_full = (udp_message_buffer[qclass_high_byte] << 8) | udp_message_buffer[qclass_low_byte];


                        if (qtype_full == 251 || qtype_full == 252) {

                            dns_error_response(udp_message_buffer, received_udp_message_length, 5, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                                continue;
                            }

                            //end of query
                        }

                        if (qclass_full != 1) {

                            dns_error_response(udp_message_buffer, received_udp_message_length, 4, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                             int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                                continue;
                            }

                            //end of query
                        }



                        int optional_section_index = qname_end_index + 5;
                        int opt_record_number = 0;

                        for (int index = 0; index < ancount_record_count; index++) {
                            optional_section_index = optional_section_record_parser(udp_message_buffer, received_udp_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                            if (optional_record_type_flag == true) {
                              dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                              int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                if (send_error_response == -1) {
                                    //ERR
                                    continue;
                                }

                                //end of query
                            
                            }
                        }

                        for (int jndex = 0; jndex < nscount_record_count; jndex++) {
                            optional_section_index = optional_section_record_parser(udp_message_buffer, received_udp_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                            if (optional_record_type_flag ==true) {
                                
                                dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);
                            
                                if (send_error_response == -1) {
                                    //ERR
                                    continue;
                                }

                                //end of query
                            }
                        }
                        
                        for (int kndex = 0; kndex < arcount_record_count; kndex++) {
                            bool optional_root_name = (udp_message_buffer[optional_section_index] == 0);

                            optional_section_index = optional_section_record_parser(udp_message_buffer, received_udp_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                            if (optional_record_type_flag == true) {
                                opt_record_number++;

                                if (optional_root_name == false) {
                                    dns_error_response(udp_message_buffer, received_udp_message_length, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                    int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_error_response == -1) {
                                        //ERR
                                        continue;
                                    }

                                    //end of query
                                }

                                if (opt_record_number == 1) {
                                    opt_in_response_flag = true;
                                    //Valid

                                }
                            }
                        }

                        bool result_of_blocklist_validation = validation_blocking_domain_name(qname, blocklist_hashtable);          //Blocklist validation
                        if (result_of_blocklist_validation == true) {
                            dns_error_response(udp_message_buffer, received_udp_message_length, 3, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            int send_error_response = sendto(udp_v4_socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }

                            continue;
                        }



                    }
                }
            }
        }

        else if (inet_pton(AF_INET6, args->address, &ipv6)){

            int udp_v6_socket_fd = socket(AF_INET6, SOCK_DGRAM, 0);
            int tcp_v6_socket_fd = socket(AF_INET6, SOCK_STREAM, 0);

            if (udp_v6_socket_fd == -1 || tcp_v6_socket_fd == -1) {

                close(udp_v6_socket_fd);
                close(tcp_v6_socket_fd);

                return EX_UNAVAILABLE;
                
            }

            struct sockaddr_in6 bind_v6_addr;


            bind_v6_addr.sin6_family = AF_INET6;

            if (inet_pton(AF_INET6, args->address, &ipv6) == 1) {
                bind_v6_addr.sin6_addr = ipv6;
            }

            bind_v6_addr.sin6_port = htons(args->port);



            int udp_v6_bind_res = bind(udp_v6_socket_fd,(struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
            if (udp_v6_bind_res == -1) {
                close(udp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }


            int tcp_v6_bind_res = bind(tcp_v6_socket_fd, (struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
            if (tcp_v6_bind_res == -1) {
                close(tcp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }


            int listen_tcp_v6_stage = listen(tcp_v6_socket_fd, 12);      //konštantu SOMAXCONN

            if (listen_tcp_v6_stage == -1) {
                close(tcp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }
        }
        else {
            return EX_UNAVAILABLE;
        }

    } 

    else {
        struct in_addr ipv4;
        struct in6_addr ipv6;

        int udp_v4_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
        int udp_v6_socket_fd = socket(AF_INET6, SOCK_DGRAM, 0);

        if (udp_v4_socket_fd == -1 || udp_v6_socket_fd == -1) {

            close(udp_v4_socket_fd);
            close(udp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        int tcp_v4_socket_fd = socket(AF_INET, SOCK_STREAM, 0);
        int tcp_v6_socket_fd = socket(AF_INET6, SOCK_STREAM, 0);

        if (tcp_v4_socket_fd == -1 || tcp_v6_socket_fd == -1) {

            close(tcp_v4_socket_fd);
            close(tcp_v6_socket_fd);

            return EX_UNAVAILABLE;
                
        }

        struct sockaddr_in bind_v4_addr;
        struct sockaddr_in6 bind_v6_addr;

        
        bind_v4_addr.sin_family = AF_INET;

        bind_v4_addr.sin_addr.s_addr = htonl(INADDR_ANY);

        bind_v6_addr.sin6_family = AF_INET6;

        bind_v6_addr.sin6_addr = in6addr_any;
        

        bind_v4_addr.sin_port = htons(args->port);
        bind_v6_addr.sin6_port = htons(args->port);


        int udp_v6_bind_res = bind(udp_v6_socket_fd,(struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
        if (udp_v6_bind_res == -1) {
            close(udp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }


        int tcp_v6_bind_res = bind(tcp_v6_socket_fd, (struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
        if (tcp_v6_bind_res == -1) {
            close(tcp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        int listen_tcp_v4_stage = listen(tcp_v4_socket_fd, 12);      //konštantu SOMAXCONN

        if (listen_tcp_v4_stage == -1) {
            close(tcp_v4_socket_fd);

            return EX_UNAVAILABLE;
        }

        int listen_tcp_v6_stage = listen(tcp_v6_socket_fd, 12);      //konštantu SOMAXCONN

        if (listen_tcp_v6_stage == -1) {
            close(tcp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
        cleanup_sockets_func(tcp_v6_socket_fd, udp_v6_socket_fd);
    }

    return 0;

}
