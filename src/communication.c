#include <stdlib.h>
#include <stdio.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include <signal.h>


#include "error_codes.h"
#include "cli_params.h"
#include "signal_util.h"
#include "communication.h"
#include "blocklist.h"
#include "doh.h"
#include "logging.h"

void dns_error_response(char dns_message_buffer[], enum DnsResponseCode response_code, bool question_parsed, int qname_end_index, bool opt_in_response_flag, bool optional_record_type_flag, uint16_t optional_record_class, char dns_response_buffer_var[], int *dns_response_length_var) {
    (void)optional_record_type_flag;

    uint8_t qr_for_response = 0x80;
    uint8_t opcode_for_response = dns_message_buffer[2] & 0x78;
    uint8_t rd_for_repsonse = dns_message_buffer[2] & 0x01;

    uint8_t cd_for_response = dns_message_buffer[3] & 0x10;
    uint8_t ra_for_response = 0x80;
    uint8_t ad_for_response = dns_message_buffer[3] & 0x00;
    uint8_t z_for_response = dns_message_buffer[3] & 0x00;


    int index;

    int udp_error_response_limit;
    int end_of_response_lenght;

    if (question_parsed == true) {
        for (index = 12; index < qname_end_index + 1; index++) {
            dns_response_buffer_var[index] = dns_message_buffer[index];
        }

        dns_response_buffer_var[4] = 0x00;
        dns_response_buffer_var[5] = 0x01;

        //QNAME copied

        dns_response_buffer_var[qname_end_index + 1] = dns_message_buffer[qname_end_index + 1];    //QTYPE
        dns_response_buffer_var[qname_end_index + 2] = dns_message_buffer[qname_end_index + 2];

        dns_response_buffer_var[qname_end_index + 3] = dns_message_buffer[qname_end_index + 3];    //QCLASS
        dns_response_buffer_var[qname_end_index + 4] = dns_message_buffer[qname_end_index + 4];
        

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

        dns_response_buffer_var[4] = 0x00;
        dns_response_buffer_var[5] = 0x00;

        dns_response_buffer_var[10] = 0x00;     //ARCOUNT
        dns_response_buffer_var[11] = 0x00;

        udp_error_response_limit = 512;
        end_of_response_lenght = 12;

    }

    //DNS Response
    dns_response_buffer_var[0] = dns_message_buffer[0];     //ID
    dns_response_buffer_var[1] = dns_message_buffer[1];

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

int optional_section_record_parser(char dns_message_buffer[], int received_dns_message_length, int optional_section_index, bool *optional_record_type_flag, uint16_t *optional_record_class) {
    int name_record_remaining_count = dns_message_buffer[optional_section_index];

    while (optional_section_index < received_dns_message_length) {
        if (dns_message_buffer[optional_section_index] == 0) {
            optional_section_index++;

            break;
                                    
        }
        
        if (optional_section_index + 1 >= received_dns_message_length) {
            return -1;
        }

        else if ((((dns_message_buffer[optional_section_index] << 8) | dns_message_buffer[optional_section_index + 1]) >> 14) == 3){        
            optional_section_index += 2;
            break;
          
        }
        else {
            name_record_remaining_count = dns_message_buffer[optional_section_index];
            optional_section_index = optional_section_index + name_record_remaining_count + 1;
        }
    }

    *optional_record_type_flag = (((dns_message_buffer[optional_section_index] << 8) | dns_message_buffer[optional_section_index + 1]) == 41);

    optional_section_index += 2;

    *optional_record_class = ((dns_message_buffer[optional_section_index] << 8 | dns_message_buffer[optional_section_index + 1]));

    optional_section_index += 6;    // CLASS + TTL

    uint16_t optional_record_rdlength = (((dns_message_buffer[optional_section_index] << 8) | dns_message_buffer[optional_section_index + 1]) | 0x00);


    int next_record_index = optional_section_index + 2 + optional_record_rdlength;
    
    if (next_record_index > received_dns_message_length) {
        return -1;
    }

    return next_record_index;
                                
}

void cleanup_sockets_func(int tcp_socket, int udp_socket) {

    if (tcp_socket >= 0) {
        close(tcp_socket);
    }

    if (udp_socket >= 0) {
        close(udp_socket);
    }

}

void delete_socket_fd(struct pollfd socket_fd_poll[], TcpClient tcp_content_clients[], int *socket_count, int socket_number) {

    socket_fd_poll[socket_number] = socket_fd_poll[*socket_count - 1];

    tcp_content_clients[socket_number] = tcp_content_clients[*socket_count - 1];


    (*socket_count)--;
    
}

ParalWorker *actively_working_workers[65];
pthread_mutex_t actively_working_worker_mutex = PTHREAD_MUTEX_INITIALIZER;

void delete_actively_working_worker(int index_of_worker) {
    pthread_mutex_lock(&actively_working_worker_mutex);
    actively_working_workers[index_of_worker] = NULL;
    pthread_mutex_unlock(&actively_working_worker_mutex);
}

int worker_response_taken(ParalWorker *worker) {
    pthread_mutex_lock(&actively_working_worker_mutex);

    if (worker->response_is_taken == false) {
        worker->response_is_taken = true;
        pthread_mutex_unlock(&actively_working_worker_mutex);
        return 1;
    }
    else {
        pthread_mutex_unlock(&actively_working_worker_mutex);
        return 0;
    }
}

int communicate(ProgArgs *args, Hashtable *blocklist_hashtable) {

    signal(SIGPIPE, SIG_IGN);

    int udp_v4_socket_fd = -100;
    int tcp_v4_socket_fd = -100;

    int udp_v6_socket_fd = -100;
    int tcp_v6_socket_fd = -100;

    if (args->address != NULL) {

        struct in_addr ipv4;
        struct in6_addr ipv6;

        if (inet_pton(AF_INET, args->address, &ipv4)) {

            udp_v4_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
            tcp_v4_socket_fd = socket(AF_INET, SOCK_STREAM, 0);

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

            int listen_tcp_v4_stage = listen(tcp_v4_socket_fd, 12);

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
        }

        else if (inet_pton(AF_INET6, args->address, &ipv6)){

            udp_v6_socket_fd = socket(AF_INET6, SOCK_DGRAM, 0);
            tcp_v6_socket_fd = socket(AF_INET6, SOCK_STREAM, 0);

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

            int ipaddress_v6_only = 1;

            if (setsockopt(udp_v6_socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipaddress_v6_only, sizeof(ipaddress_v6_only)) == -1) {
                cleanup_sockets_func(tcp_v6_socket_fd, udp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }


            int udp_v6_bind_res = bind(udp_v6_socket_fd,(struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
            if (udp_v6_bind_res == -1) {
                close(udp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }


            if (setsockopt(tcp_v6_socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipaddress_v6_only, sizeof(ipaddress_v6_only)) == -1) {
                cleanup_sockets_func(tcp_v6_socket_fd, udp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }

            int tcp_v6_bind_res = bind(tcp_v6_socket_fd, (struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
            if (tcp_v6_bind_res == -1) {
                close(tcp_v6_socket_fd);

                return EX_UNAVAILABLE;
            }


            int listen_tcp_v6_stage = listen(tcp_v6_socket_fd, 12);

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

        udp_v4_socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
        udp_v6_socket_fd = socket(AF_INET6, SOCK_DGRAM, 0);

        if (udp_v4_socket_fd == -1 || udp_v6_socket_fd == -1) {

            close(udp_v4_socket_fd);
            close(udp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        tcp_v4_socket_fd = socket(AF_INET, SOCK_STREAM, 0);
        tcp_v6_socket_fd = socket(AF_INET6, SOCK_STREAM, 0);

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

        int ipaddress_v6_only = 1;

        int udp_v4_bind_res = bind(udp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
        if (udp_v4_bind_res == -1) {
            close(udp_v4_socket_fd);

            return EX_UNAVAILABLE;
        }

        int tcp_v4_bind_res = bind(tcp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
        if (tcp_v4_bind_res == -1) {
            close(tcp_v4_socket_fd);

            return EX_UNAVAILABLE;
        } 

        if (setsockopt(udp_v6_socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipaddress_v6_only, sizeof(ipaddress_v6_only)) == -1) {
            cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
            return EX_UNAVAILABLE;
        }

        int udp_v6_bind_res = bind(udp_v6_socket_fd,(struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
        if (udp_v6_bind_res == -1) {
            close(udp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        if (setsockopt(tcp_v6_socket_fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipaddress_v6_only, sizeof(ipaddress_v6_only)) == -1) {
            cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
            return EX_UNAVAILABLE;
        }

        int tcp_v6_bind_res = bind(tcp_v6_socket_fd, (struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
        if (tcp_v6_bind_res == -1) {
            close(tcp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }

        int listen_tcp_v4_stage = listen(tcp_v4_socket_fd, 12);

        if (listen_tcp_v4_stage == -1) {
            close(tcp_v4_socket_fd);

            return EX_UNAVAILABLE;
        }

        int listen_tcp_v6_stage = listen(tcp_v6_socket_fd, 12);

        if (listen_tcp_v6_stage == -1) {
            close(tcp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }
    }

    struct pollfd socket_fd_poll[505];
    int socket_count = 0;

    if (udp_v4_socket_fd >= 0) {
        socket_fd_poll[socket_count].fd = udp_v4_socket_fd;
        socket_fd_poll[socket_count].events = POLLIN;
        socket_count++;
    }

    if (tcp_v4_socket_fd >= 0) {
        socket_fd_poll[socket_count].fd = tcp_v4_socket_fd;
        socket_fd_poll[socket_count].events = POLLIN;
        socket_count++;
    }

    if (udp_v6_socket_fd >= 0) {
        socket_fd_poll[socket_count].fd = udp_v6_socket_fd;
        socket_fd_poll[socket_count].events = POLLIN;
        socket_count++;
    }

    if (tcp_v6_socket_fd >= 0) {
        socket_fd_poll[socket_count].fd = tcp_v6_socket_fd;
        socket_fd_poll[socket_count].events = POLLIN;
        socket_count++;
    }

    int number_of_listening_sockets = socket_count;

    if (udp_v4_socket_fd >= 0) {
        if (args->address == NULL) {
            fprintf(stderr, "listening on 0.0.0.0:%d\n", args->port);
        } else {
            fprintf(stderr, "listening on %s:%d\n", args->address, args->port);
        }
    }
    if (udp_v6_socket_fd >= 0) {
        if (args->address == NULL) {
            fprintf(stderr, "listening on [::]:%d\n", args->port);
        } else {
            fprintf(stderr, "listening on [%s]:%d\n", args->address, args->port);
        }
    }
    if (tcp_v6_socket_fd >= 0) {
        if (args->address == NULL) {
            fprintf(stderr, "listening on [::]:%d\n", args->port);
        } else {
            fprintf(stderr, "listening on [%s]:%d\n", args->address, args->port);
        }
    }
    if (tcp_v4_socket_fd >= 0) {
       if (args->address == NULL) {
            fprintf(stderr, "listening on 0.0.0.0:%d\n", args->port);
        } else {
            fprintf(stderr, "listening on %s:%d\n", args->address, args->port);
        }
    }


    TcpClient *tcp_content_clients = malloc(505 * sizeof(TcpClient));

    fprintf(stderr,"The limit of current requests is 65\n");

    while (shutdown_flag == 0) {

        for (int index_of_tcp_client = number_of_listening_sockets; index_of_tcp_client < socket_count; index_of_tcp_client++) {
            if (difftime(time(NULL), tcp_content_clients[index_of_tcp_client].interval_from_last_change) >= 10) {
                close(socket_fd_poll[index_of_tcp_client].fd);

                delete_socket_fd(socket_fd_poll, tcp_content_clients, &socket_count, index_of_tcp_client);

                index_of_tcp_client--;
            }
        }

        int poll_result = poll(socket_fd_poll, socket_count, 510);  //check for events to 510ms

        if (poll_result == -1) {
            if (shutdown_flag == 1) {
                break;
            }

            cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
            cleanup_sockets_func(tcp_v6_socket_fd, udp_v6_socket_fd);

            return EX_UNAVAILABLE;
        }


        for (int index_socket_fd_poll_buffer = 0; index_socket_fd_poll_buffer < socket_count; index_socket_fd_poll_buffer++) {

            char dns_message_buffer[65535];
            int received_dns_message_length;

            bool question_parsed;
            int qname_index;
            char qname[256];
            int qname_end_index;
            bool opt_in_response_flag;
            bool optional_record_type_flag;
            uint16_t optional_record_class;

            char qname_log_buffer[256];
            int qname_log_buffer_length;

            char dns_response_buffer_var[999];         //size of the buff
            int dns_response_length_var;

            struct sockaddr_storage client_address;
            socklen_t client_addr_len = sizeof(client_address);

            int client_socket_fd;

            bool tcp_client_flag = false;

            uint16_t size_of_received_stream;

            uint8_t size_of_stream_high;
            uint8_t size_of_stream_low;

            bool stop_processing_message_flag = false;

            if (!(socket_fd_poll[index_socket_fd_poll_buffer].revents & POLLIN)) {
                continue;
            }

            if ((socket_fd_poll[index_socket_fd_poll_buffer].fd == udp_v4_socket_fd) || (socket_fd_poll[index_socket_fd_poll_buffer].fd == udp_v6_socket_fd))  {
                if (socket_fd_poll[index_socket_fd_poll_buffer].revents & POLLIN) {


                    received_dns_message_length = recvfrom(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_message_buffer, sizeof(dns_message_buffer), 0, (struct sockaddr*)&client_address, &client_addr_len);

                    if (received_dns_message_length == -1) {
                        continue;
                    }

                }
            }

            else if ((socket_fd_poll[index_socket_fd_poll_buffer].fd == tcp_v4_socket_fd) || (socket_fd_poll[index_socket_fd_poll_buffer].fd == tcp_v6_socket_fd)) {
                if (socket_fd_poll[index_socket_fd_poll_buffer].revents & POLLIN) {

                    client_socket_fd = accept(socket_fd_poll[index_socket_fd_poll_buffer].fd, (struct sockaddr *)&client_address, &client_addr_len);

                    if (client_socket_fd == -1) {
                        continue;
                    }

                    tcp_content_clients[socket_count].interval_from_last_change = time(NULL);

                    if (socket_count < 505) {   //adding new tcp client, if array has free place
                        socket_fd_poll[socket_count].fd = client_socket_fd;
                        socket_fd_poll[socket_count].events = POLLIN;

                        tcp_content_clients[socket_count].received_messages_bytes_count = 0;
                        tcp_content_clients[socket_count].client_address = client_address;

                        socket_count++;
                    }
                    else {
                        close(client_socket_fd);
                    }

                    continue;

                }
            }

            else {
                tcp_client_flag = true;

                client_address = tcp_content_clients[index_socket_fd_poll_buffer].client_address;

                received_dns_message_length = recv(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count + tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer, sizeof(tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer) - tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count, 0);

                tcp_content_clients[index_socket_fd_poll_buffer].interval_from_last_change = time(NULL);

                if (received_dns_message_length == -1 ) {

                    cleanup_sockets_func(socket_fd_poll[index_socket_fd_poll_buffer].fd, -1);

                    delete_socket_fd(socket_fd_poll, tcp_content_clients, &socket_count, index_socket_fd_poll_buffer);

                    continue;

                }

                if (received_dns_message_length == 0 ) {
                    close(socket_fd_poll[index_socket_fd_poll_buffer].fd);

                    delete_socket_fd(socket_fd_poll, tcp_content_clients, &socket_count, index_socket_fd_poll_buffer);

                    index_socket_fd_poll_buffer--;
                    continue;

                }

                if (received_dns_message_length > 0) {
                    tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count += received_dns_message_length;
                }


                else {
                    continue;
                }

            }


            while (stop_processing_message_flag != true) {

                question_parsed = false;
                qname_index = 12;

                qname_end_index = 0;
                opt_in_response_flag = false;
                optional_record_type_flag = false;
                optional_record_class = 0;

                qname_log_buffer_length = 0;


                if (tcp_client_flag == true) {

                    received_dns_message_length = 0;

                    if (tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count >= 2) {  //2 byte tcp prefix
                        size_of_stream_high = tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer[0];
                        size_of_stream_low = tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer[1];

                    } 
                    else {
                        break;
                    }

                    size_of_received_stream = ((size_of_stream_high << 8) | size_of_stream_low);    //dns message length from the bytes

                    if (tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count >= 2 + size_of_received_stream) {
                        memcpy(dns_message_buffer, tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer + 2, size_of_received_stream);

                        received_dns_message_length = size_of_received_stream;

                        int remaining_part_of_tcp_buf = tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count - (2 + size_of_received_stream);

                        int size_of_second_message = size_of_received_stream + 2;
                        int bytes_to_transfer = tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count - size_of_second_message;

                        memmove(tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer, tcp_content_clients[index_socket_fd_poll_buffer].message_content_buffer + size_of_second_message, bytes_to_transfer);

                        tcp_content_clients[index_socket_fd_poll_buffer].received_messages_bytes_count = remaining_part_of_tcp_buf;
                    }
                    else {
                        break;
                    }
                }
                else {
                    stop_processing_message_flag = true;    //udp message
                }


                if (received_dns_message_length < 12) { 

                    log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "dropped", 0, question_parsed, qname_log_buffer, 0);

                    if (tcp_client_flag == true) {
                        cleanup_sockets_func(socket_fd_poll[index_socket_fd_poll_buffer].fd, -1);

                        delete_socket_fd(socket_fd_poll, tcp_content_clients, &socket_count, index_socket_fd_poll_buffer);

                        index_socket_fd_poll_buffer--;
                        break;
                    }

                    continue;

                } else {
                    if ((dns_message_buffer[2] & 0x80) != 0) {
                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "dropped", 0, question_parsed, qname_log_buffer, 0);

                        if (tcp_client_flag == true) {
                            cleanup_sockets_func(socket_fd_poll[index_socket_fd_poll_buffer].fd, -1);

                            delete_socket_fd(socket_fd_poll, tcp_content_clients, &socket_count, index_socket_fd_poll_buffer);

                            index_socket_fd_poll_buffer--;
                            break;
                            
                        }

                        continue;

                    }

                    if ((dns_message_buffer[2] & 0x78) != 0) {
                        dns_error_response(dns_message_buffer, 4, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);


                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;
                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");
                                    break;
                                }

                            }
                        }
                        else {

                            if (tcp_client_flag == true) {
                                char tcp_response_buffer[2 + dns_response_length_var];

                                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                int send_error_response_receiving_amount = 0;


                                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                    int previous_amount = send_error_response_receiving_amount;

                                    send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                    if (send_error_response_receiving_amount <= previous_amount) {
                                        fprintf(stderr, "tcp response failed to send.\n");

                                        break;
                                    }

                                }
                            }
                            else {
                                int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                if (send_error_response == -1) {
                                    //ERR
                                }
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "invalid", 4, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;

                        //end of query
                    }

                    uint16_t qdcount_high_shift = dns_message_buffer[4] << 8;
                    if ((qdcount_high_shift | dns_message_buffer[5]) != 1) {
                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;
                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {

                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "invalid", 1, question_parsed, qname_log_buffer, 0);

                        continue;
                    }

                    uint16_t ancount_record_count = ((dns_message_buffer[6] << 8) | dns_message_buffer[7]);
                    uint16_t nscount_record_count = ((dns_message_buffer[8] << 8) | dns_message_buffer[9]);
                    uint16_t arcount_record_count = ((dns_message_buffer[10] << 8) | dns_message_buffer[11]);

                    int label_remaining_count;

                    size_t qname_index_write = 0;

                    bool qname_error_flag = false;


                    while (qname_index < received_dns_message_length) {
                        if (dns_message_buffer[qname_index] == 0) {

                            qname_log_buffer_length = qname_index - 12 + 1;

                            if (qname_log_buffer_length > 255) {
                                qname_error_flag = true;
                                break;
                            }

                            qname_log_buffer[qname_index - 12] = dns_message_buffer[qname_index];
                            qname_end_index = qname_index;
                            
                            break;
                        
                        }
                        else {
                            label_remaining_count = dns_message_buffer[qname_index];

                            if (label_remaining_count > 63) {
                                qname_error_flag = true;
                                break;
                            }

                            qname_log_buffer[qname_index - 12] = dns_message_buffer[qname_index];

                            qname_index++;


                            if (qname_index + label_remaining_count < received_dns_message_length) {
                                if (label_remaining_count + qname_index_write < sizeof(qname)) {
                                    for (; label_remaining_count != 0; label_remaining_count--) {
                                        qname[qname_index_write] = dns_message_buffer[qname_index];

                                        qname_log_buffer[qname_index - 12] = dns_message_buffer[qname_index];

                                        qname_index_write++;
                                        
                                        qname_index++;
                                    
                                    }
                                }
                                else {
                                    dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                    if (tcp_client_flag == true) {
                                        char tcp_response_buffer[2 + dns_response_length_var];

                                        tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                        tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                        memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                        int send_error_response_receiving_amount = 0;


                                        while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                            int previous_amount = send_error_response_receiving_amount;

                                            send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                            
                                            if (send_error_response_receiving_amount <= previous_amount) {
                                                fprintf(stderr, "tcp response failed to send.\n");

                                                break;
                                            }

                                        }
                                    }
                                    else {
                                        int send_eror_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                        if (send_eror_response == -1) {
                                            //ERR
                                        }

                                    }

                                    qname_error_flag = true;
                                    break;
                                }
                            }
                            else {
                                dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);


                                if (tcp_client_flag == true) {
                                    char tcp_response_buffer[2 + dns_response_length_var];

                                    tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                    tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                    memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                    int send_error_response_receiving_amount = 0;


                                    while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                        int previous_amount = send_error_response_receiving_amount;

                                        send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                        if (send_error_response_receiving_amount <= previous_amount) {
                                            fprintf(stderr, "tcp response failed to send.\n");

                                            break;
                                        }

                                    }
                                }
                                else {
                                    int send_eror_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_eror_response == -1) {
                                        //ERR
                                    }
                                }

                                qname_error_flag = true;
                                break;
                            }
                        

                            if (qname_index < received_dns_message_length) {
                                if (label_remaining_count == 0 && dns_message_buffer[qname_index] == '\0') {
                                    //PASS
                                }
                                else {
                                    if (qname_index_write + 1 < sizeof(qname)) {
                                        qname[qname_index_write] = '.';

                                        qname_index_write++;
                                    }
                                    else {      //Owerflow
                                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                        if (tcp_client_flag == true) {
                                            char tcp_response_buffer[2 + dns_response_length_var];

                                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                            int send_error_response_receiving_amount = 0;


                                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                                int previous_amout = send_error_response_receiving_amount;

                                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                                if (send_error_response_receiving_amount <= previous_amout) {
                                                    fprintf(stderr, "tcp response failed to send.\n");

                                                    break;
                                                }

                                            }
                                        }
                                        else {
                                            int send_eror_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                            if (send_eror_response == -1) {
                                                //ERR
                                            }
                                        }
                                        
                                        qname_error_flag = true;
                                        break;
                                    }
                                }
                            }
                            else {
                                dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                if (tcp_client_flag == true) {
                                    char tcp_response_buffer[2 + dns_response_length_var];

                                    tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                    tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                    memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                    int send_error_response_receiving_amount = 0;


                                    while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                        int previous_amount = send_error_response_receiving_amount;

                                        send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                        if (send_error_response_receiving_amount <= previous_amount) {
                                            fprintf(stderr, "tcp response failed to send.\n");

                                            break;
                                        }

                                    }
                                }
                                else {
                                    int send_eror_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_eror_response == -1) {
                                        //ERR
                                    }
                                }

                                qname_error_flag = true;
                                break;
                            }

                            if (qname_index >= received_dns_message_length){
                                dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                                if (tcp_client_flag == true) {
                                    char tcp_response_buffer[2 + dns_response_length_var];

                                    tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                    tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                    memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                    int send_error_response_receiving_amount = 0;


                                    while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                        int previous_amount = send_error_response_receiving_amount;

                                        send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                        if (send_error_response_receiving_amount <= previous_amount) {
                                            fprintf(stderr, "tcp response failed to send.\n");

                                            break;
                                        }

                                    }
                                }
                                else {    
                                    int send_eror_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_eror_response == -1) {
                                        //ERR
                                    }
                                }

                                qname_error_flag = true;
                                break;
                            }

                            qname[qname_index_write] = '\0';
                        }
                    }

                    if (qname_end_index == 0) {
                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;

                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);
                                
                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "invalid", 1, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }

                    if (qname_end_index + 4 >= received_dns_message_length) {
                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;

                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, 0, "invalid", 1, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }

                    question_parsed = true;

                    int qtype_high_byte = qname_end_index + 1;
                    int qtype_low_byte = qname_end_index + 2;

                    int qclass_high_byte = qname_end_index + 3;
                    int qclass_low_byte = qname_end_index + 4;

                    uint16_t qtype_full = (dns_message_buffer[qtype_high_byte] << 8) | dns_message_buffer[qtype_low_byte];

                    uint16_t qclass_full = (dns_message_buffer[qclass_high_byte] << 8) | dns_message_buffer[qclass_low_byte];


                    int optional_section_index = qname_end_index + 5;
                    int opt_record_number = 0;

                    bool optional_section_error_flag = false;

                    for (int index = 0; index < ancount_record_count; index++) {           //ANSWER
                        if (optional_section_index >= received_dns_message_length){
                            optional_section_error_flag = true;
                            break;
                        }
                        optional_section_index = optional_section_record_parser(dns_message_buffer, received_dns_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                        if (optional_record_type_flag == true) {
                            opt_in_response_flag = false;

                            optional_section_error_flag = true;
                            break;
                        }
                    }

                    if (optional_section_error_flag == true) {
                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                
                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr,"tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "invalid", 1, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }

                    for (int jndex = 0; jndex < nscount_record_count; jndex++) {        //AUTHORITY
                        if (optional_section_index >= received_dns_message_length){
                            optional_section_error_flag = true;
                            break;
                        }
                        optional_section_index = optional_section_record_parser(dns_message_buffer, received_dns_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                        if (optional_record_type_flag ==true) {
                            opt_in_response_flag = false;

                            //end of query
                            optional_section_error_flag = true;
                            break;
                        }
                    }

                    if (optional_section_error_flag == true) {
                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                
                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr,"tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "invalid", 1, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }
                    
                    for (int kndex = 0; kndex < arcount_record_count; kndex++) {        //ADDITIONAL
                        if (optional_section_index >= received_dns_message_length){
                            optional_section_error_flag = true;
                            break;
                        }

                        bool optional_root_name = (dns_message_buffer[optional_section_index] == 0);

                        optional_section_index = optional_section_record_parser(dns_message_buffer, received_dns_message_length, optional_section_index, &optional_record_type_flag, &optional_record_class);

                        if (optional_section_index == -1) {
                            optional_section_error_flag = true;
                            break;
                        }

                        if (optional_record_type_flag == true) {
                            opt_record_number++;

                            if (optional_root_name == false) {
                                opt_in_response_flag = false;
                                optional_section_error_flag = true;
                                break;
                            }

                            if (opt_record_number == 1) {
                                opt_in_response_flag = true;

                            }
                            else {
                                opt_in_response_flag = false;

                                optional_section_error_flag = true;
                                break;
                            }
                        }
                    }

                    if (optional_section_error_flag == true) {

                        dns_error_response(dns_message_buffer, 1, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                
                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr,"tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "invalid", 1, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }


                    if (qclass_full != 1) {

                        dns_error_response(dns_message_buffer, 4, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);


                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            
                            if (tcp_client_flag == true) {
                                char tcp_response_buffer[2 + dns_response_length_var];

                                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                int send_error_response_receiving_amount = 0;

                                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                    int previous_amount = send_error_response_receiving_amount;

                                    send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                    if (send_error_response_receiving_amount <= previous_amount) {
                                        fprintf(stderr, "tcp response failed to send \n");

                                        break;
                                    }

                                }
                            }
                            else {
                                int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                if (send_error_response == -1) {
                                    //ERR
                                }
                            }

                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "invalid", 4, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                        //end of query
                    }

                    if (qtype_full == 251 || qtype_full == 252) {

                        dns_error_response(dns_message_buffer, 5, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                
                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr,"tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "invalid", 5, question_parsed, qname_log_buffer, qname_log_buffer_length);


                        continue;
                        //end of query
                    }



                    bool result_of_blocklist_validation = validation_blocking_domain_name(qname, blocklist_hashtable);          //Blocklist validation
                    if (result_of_blocklist_validation == true) {
                        dns_error_response(dns_message_buffer, 3, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "blocked", 3, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }

                    ParalWorker *worker = malloc(sizeof(ParalWorker));

                    if (worker == NULL) {
                        //ERR
                        dns_error_response(dns_message_buffer, 2, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;

                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {

                            if (tcp_client_flag == true) {
                                char tcp_response_buffer[2 + dns_response_length_var];

                                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                int send_error_response_receiving_amount = 0;


                                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                    int previous_amount = send_error_response_receiving_amount;

                                    send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                    if (send_error_response_receiving_amount <= previous_amount) {
                                        fprintf(stderr, "tcp response failed to send.\n");

                                        break;
                                    }

                                }
                            }
                            else {
                                if (tcp_client_flag == true) {
                                    char tcp_response_buffer[2 + dns_response_length_var];

                                    tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0x0F;
                                    tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                    memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                    int send_error_response_receiving_amount = 0;


                                    while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                        int previous_amount = send_error_response_receiving_amount;
                                        send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                        if (send_error_response_receiving_amount <= previous_amount) {
                                            fprintf(stderr, "tcp response failed to send.\n");

                                            break;
                                        }

                                    }
                                }
                                else {
                                    int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                    if (send_error_response == -1) {
                                        //ERR
                                    }
                                }
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "forwarded", 2, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        continue;
                    }

                    worker->dns_query_length = received_dns_message_length;
                    worker->doh_url = args->doh_url;
                    worker->timeout_for_response = args->timeout;
                    worker->tls_certificate_flag = !args->insecure;

                    worker->dns_query_buffer = malloc(received_dns_message_length);

                    if (worker->dns_query_buffer == NULL) {
                        //ERR
                        dns_error_response(dns_message_buffer, 2, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;
                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");

                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "forwarded", 2, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        free(worker);

                        continue;
                    }

                    memcpy(worker->dns_query_buffer, dns_message_buffer, received_dns_message_length);

                    memcpy(&worker->client_address, &client_address, client_addr_len);

                    worker->initial_id = (worker->dns_query_buffer[0] << 8) | worker->dns_query_buffer[1];
                    worker->client_addr_len = client_addr_len;
                    worker->socket_fd = socket_fd_poll[index_socket_fd_poll_buffer].fd;
                    worker->is_tcp_flag = tcp_client_flag;

                    worker->qname_end_index = qname_end_index;
                    worker->question_parsed = question_parsed;
                    worker->opt_in_response_flag = opt_in_response_flag;
                    worker->optional_record_type_flag = optional_record_type_flag;
                    worker->optional_record_class = optional_record_class;

                    //logging
                    memcpy(worker->qname, qname, strlen(qname) + 1);

                    worker->qtype_full = qtype_full;
                    worker->qclass_full = qclass_full;

                    memcpy(worker->qname_log_buffer, qname_log_buffer, qname_log_buffer_length);
                    worker->qname_log_buffer_length = qname_log_buffer_length;

                    pthread_t doh_worker_thread;

                    int index_in_arr;

                    pthread_mutex_lock(&actively_working_worker_mutex);

                    worker->response_is_taken = false;

                    for (index_in_arr = 0; index_in_arr < 65; index_in_arr++) {
                        if (actively_working_workers[index_in_arr] == NULL) {
                            worker->worker_index_in_arr = index_in_arr;
                            actively_working_workers[index_in_arr] = worker;

                            break;
                        }
                        else if (actively_working_workers[index_in_arr] != NULL && index_in_arr == 64) {
                            pthread_mutex_unlock(&actively_working_worker_mutex);

                            dns_error_response(dns_message_buffer, 2, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                            if (tcp_client_flag == true) {
                                char tcp_response_buffer[2 + dns_response_length_var];

                                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                                int send_error_response_receiving_amount = 0;


                                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                    int previous_amount = send_error_response_receiving_amount;

                                    send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                    
                                    if (send_error_response_receiving_amount <= previous_amount) {
                                        fprintf(stderr,"tcp response failed to send.\n");

                                        break;
                                    }
                                }
                            }
                            else {
                                int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                                if (send_error_response == -1) {
                                    //ERR
                                }
                            }

                            log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "forwarded", 2, question_parsed, qname_log_buffer, qname_log_buffer_length);

                            free(worker->dns_query_buffer);
                            free(worker);
                        }
                    }

                    if (index_in_arr == 65) {
                        continue;
                    }
                    
                    pthread_mutex_unlock(&actively_working_worker_mutex);

                    int born_of_thread = pthread_create(&doh_worker_thread, NULL, doh_worker, worker);

                    if (born_of_thread != 0) {
                        //ERR
                        dns_error_response(dns_message_buffer, 2, question_parsed, qname_end_index, opt_in_response_flag, optional_record_type_flag, optional_record_class, dns_response_buffer_var, &dns_response_length_var);

                        if (tcp_client_flag == true) {
                            char tcp_response_buffer[2 + dns_response_length_var];

                            tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                            tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                            memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                            int send_error_response_receiving_amount = 0;


                            while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                                int previous_amount = send_error_response_receiving_amount;
                                send_error_response_receiving_amount += send(socket_fd_poll[index_socket_fd_poll_buffer].fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                                if (send_error_response_receiving_amount <= previous_amount) {
                                    fprintf(stderr, "tcp response failed to send.\n");
                                    break;
                                }

                            }
                        }
                        else {
                            int send_error_response = sendto(socket_fd_poll[index_socket_fd_poll_buffer].fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&client_address, client_addr_len);

                            if (send_error_response == -1) {
                                //ERR
                            }
                        }

                        log_dns_query_for_client((struct sockaddr *)&client_address, qname, qtype_full, "forwarded", 2, question_parsed, qname_log_buffer, qname_log_buffer_length);

                        delete_actively_working_worker(worker->worker_index_in_arr);

                        free(worker->dns_query_buffer);
                        free(worker);

                        continue;
                    }

                    int reuslt_of_freeing_resources = pthread_detach(doh_worker_thread);

                    if (reuslt_of_freeing_resources != 0) {
                        //ERR
                    }
                }
            }
        }
    }

    char dns_response_buffer_var[999];
    int dns_response_length_var= 0;

    pthread_mutex_lock(&actively_working_worker_mutex);

    for (int index_in_arr = 0; index_in_arr < 65; index_in_arr++) {

        ParalWorker *worker = actively_working_workers[index_in_arr];

        if (actively_working_workers[index_in_arr] != NULL && worker->response_is_taken == false) {
            worker->response_is_taken = true;

            dns_error_response(worker->dns_query_buffer, 2, worker->question_parsed, worker->qname_end_index, worker->opt_in_response_flag, worker->optional_record_type_flag, worker->optional_record_class, dns_response_buffer_var, &dns_response_length_var);

            dns_response_buffer_var[0] = (worker->initial_id >> 8) & 0xFF;
            dns_response_buffer_var[1] = worker->initial_id & 0xFF;

            if (worker->is_tcp_flag == true) {
                char tcp_response_buffer[2 + dns_response_length_var];

                tcp_response_buffer[0] = (dns_response_length_var >> 8) & 0xFF;
                tcp_response_buffer[1] = dns_response_length_var & 0xFF;


                memcpy(tcp_response_buffer + 2, dns_response_buffer_var, dns_response_length_var);

                int send_error_response_receiving_amount = 0;


                while (send_error_response_receiving_amount < dns_response_length_var + 2) {
                    int previous_amount = send_error_response_receiving_amount;

                    send_error_response_receiving_amount += send(worker->socket_fd, tcp_response_buffer + send_error_response_receiving_amount, 2 + dns_response_length_var - send_error_response_receiving_amount, 0);

                    
                    if (send_error_response_receiving_amount <= previous_amount) {
                        fprintf(stderr,"tcp response failed to send.\n");

                        break;
                    }

                }
            }
            else {
                int send_error_response = sendto(worker->socket_fd, dns_response_buffer_var, dns_response_length_var, 0, (struct sockaddr *)&worker->client_address, worker->client_addr_len);

                if (send_error_response == -1) {
                    //ERR
                }
            }

            log_dns_query_for_client((struct sockaddr *)&worker->client_address, worker->qname, worker->qtype_full, "forwarded", 2, worker->question_parsed, worker->qname_log_buffer, worker->qname_log_buffer_length);
        }
    }

    pthread_mutex_unlock(&actively_working_worker_mutex);

    cleanup_sockets_func(tcp_v4_socket_fd, udp_v4_socket_fd);
    cleanup_sockets_func(tcp_v6_socket_fd, udp_v6_socket_fd);

    return 0;

}
