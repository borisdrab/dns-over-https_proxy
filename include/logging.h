#ifndef LOGGING_H
#define LOGGING_H

#include <stdint.h>
#include <stdbool.h>
#include <sys/socket.h>

void log_dns_query_for_client(struct sockaddr *client_address, char qname[], uint16_t qtype_full, char *verdict, int response_code, bool question_parsed, char qname_log_buffer[], int qname_log_buffer_length);

#endif