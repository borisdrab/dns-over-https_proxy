#include <stdlib.h>
#include <stdio.h>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>


#include "error_codes.h"
#include "cli_params.h"


int communicate(ProgArgs *args) {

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

    //setsockopt(sockfd, level, optname, optval, socklen_t optlen);           // prebrate z (https://www.geeksforgeeks.org/c/socket-programming-cc/) tbd

    struct in_addr ipv4;
    struct in6_addr ipv6;

    bind_v4_addr.sin_family = AF_INET;

    if (inet_pton(AF_INET, args->address, &ipv4) == 1) {
        bind_v4_addr.sin_addr = ipv4;
    }

    bind_v4_addr.sin_port = htons(args->port);


    bind_v6_addr.sin6_family = AF_INET6;

    if (inet_pton(AF_INET6, args->address, &ipv6) == 1) {
        bind_v6_addr.sin6_addr = ipv6;
    }

    bind_v6_addr.sin6_port = htons(args->port);



    int udp_v4_bind_res = bind(udp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
    if (udp_v4_bind_res == -1) {
        return EX_UNAVAILABLE;
    }

    int udp_v6_bind_res = bind(udp_v6_socket_fd,(struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
    if (udp_v6_bind_res == -1) {
        return EX_UNAVAILABLE;
    }

    int tcp_v4_bind_res = bind(tcp_v4_socket_fd, (struct sockaddr *) &bind_v4_addr, sizeof(bind_v4_addr));
    if (tcp_v4_bind_res == -1) {
        return EX_UNAVAILABLE;
    }

    int tcp_v6_bind_res = bind(tcp_v6_socket_fd, (struct sockaddr *) &bind_v6_addr, sizeof(bind_v6_addr));
    if (tcp_v6_bind_res == -1) {
        return EX_UNAVAILABLE;
    }


    
    int listen_tcp_v4_stage = listen(tcp_v4_socket_fd, 12);      //konštantu SOMAXCONN

    if (listen_tcp_v4_stage == -1) {
        return EX_UNAVAILABLE;
    }

    int listen_tcp_v6_stage = listen(tcp_v6_socket_fd, 12);      //konštantu SOMAXCONN

    if (listen_tcp_v6_stage == -1) {
        return EX_UNAVAILABLE;
    }


    return 0;

}
