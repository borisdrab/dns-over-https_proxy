#ifndef DOH_H
#define DOH_H

#include <stdbool.h>

void *doh_worker(void *worker_data);

int doh_communication(char dns_query_buffer[], int dns_query_length, char *doh_url, int timeout_for_response, bool tls_cert_flag, char *doh_dns_response_buffer, int *doh_dns_response_length, char* qname_query_buffer, uint16_t qtype_query, uint16_t qclass_query);

#endif