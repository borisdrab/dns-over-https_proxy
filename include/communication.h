#ifndef COMMUNICATION_H
#define COMMUNICATION_H

#include <stdbool.h>
#include <sys/socket.h>
#include <stdint.h>
#include <time.h>

#include "cli_params.h"
#include "hashtable.h"

enum DnsResponseCode {
    NOERROR = 0,
    FORMERR = 1,
    SERVFAIL = 2,
    NXDOMAIN = 3,
    NOTIMP = 4,
    REFUSED = 5,
};

typedef struct {
    char message_content_buffer[65535];
    int received_messages_bytes_count;
    struct sockaddr_storage client_address;
    time_t interval_from_last_change;

} TcpClient;

typedef struct {
    char *dns_query_buffer;
    int dns_query_length;
    char *doh_url;
    int timeout_for_response;
    bool tls_certificate_flag;
    struct sockaddr_storage client_address;
    socklen_t client_addr_len;
    int socket_fd;
    bool is_tcp_flag;
    int qname_end_index;
    bool question_parsed;
    bool opt_in_response_flag;
    bool optional_record_type_flag;
    uint16_t optional_record_class;
    char qname[256];
    uint16_t qtype_full;
    uint16_t qclass_full;
    char qname_log_buffer[256];
    int qname_log_buffer_length;
    int worker_index_in_arr;
    bool response_is_taken;
    uint16_t initial_id;
    
} ParalWorker;

void dns_error_response(char udp_message_buffer[], enum DnsResponseCode response_code, bool question_parsed, int qname_end_index, bool opt_in_response_flag, bool optional_record_type_flag, uint16_t optional_record_class, char dns_response_buffer_var[], int *dns_response_length_var);

void delete_actively_working_worker(int index_of_worker);

int worker_response_taken(ParalWorker *worker);

int communicate(ProgArgs *args, Hashtable *blocklist_hashtable);

#endif