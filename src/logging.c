#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <arpa/inet.h>
#include <ctype.h>

#include "logging.h"


char integer_to_character(int number_value) {
    char character_number_buffer[] = "0123456789";
    char character_number_value = character_number_buffer[number_value];

    return character_number_value;

}


 void process_dns_qname_log(char qname_log_buffer[], int qname_log_buffer_length, char log_ready_buffer[]) {

    int label_remaining_count = qname_log_buffer[0];

    int writing_index = 0;
    int reading_index = 1;

    if (label_remaining_count == 0) {
        log_ready_buffer[0] = '.';
        log_ready_buffer[1] = '\0';

        return;
    }

    while (reading_index < qname_log_buffer_length) {
        while (label_remaining_count != 0 && reading_index < qname_log_buffer_length) {
            if (qname_log_buffer[reading_index] == '.' || qname_log_buffer[reading_index] == ';' || qname_log_buffer[reading_index] == '(' || qname_log_buffer[reading_index] == ')' || qname_log_buffer[reading_index] == '@' || qname_log_buffer[reading_index] == '$' || qname_log_buffer[reading_index] == '"' || qname_log_buffer[reading_index] == '\\' ) {
                log_ready_buffer[writing_index + 1] = qname_log_buffer[reading_index];
                log_ready_buffer[writing_index] = '\\';

                writing_index += 2;
            }
            else if (qname_log_buffer[reading_index] < 0x21 || qname_log_buffer[reading_index] > 0x7E) {

                int number_value = qname_log_buffer[reading_index];             //zmenit typ

                char hundreds = integer_to_character(number_value / 100);
                char tens = integer_to_character((number_value / 10) % 10);
                char ones = integer_to_character(number_value % 10);


                log_ready_buffer[writing_index + 1] = hundreds;
                log_ready_buffer[writing_index + 2] = tens;
                log_ready_buffer[writing_index + 3] = ones;
                log_ready_buffer[writing_index] = '\\';

                writing_index += 4;

                //dokoncit
            }
            else {

                log_ready_buffer[writing_index] = qname_log_buffer[reading_index];

                writing_index++;
            }

            reading_index++;
            label_remaining_count--;

        }

        //kontrola

        if (reading_index < qname_log_buffer_length) {
            label_remaining_count = qname_log_buffer[reading_index];
        }

        log_ready_buffer[writing_index] = '.';
        writing_index++;
        reading_index++;
    }

    log_ready_buffer[writing_index] = '\0';

    for (int index = 0; index < writing_index; index++) {
        log_ready_buffer[index] = tolower(log_ready_buffer[index]);
    }
    
}


void log_dns_query_for_client(struct sockaddr *client_address, char qname[], uint16_t qtype_full, char *verdict, int response_code, bool question_parsed, char qname_log_buffer[], int qname_log_buffer_length) {
    (void)qname;        //kvoli warning

    char *rcode_name_buffer[16] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI", NULL, NULL, NULL};
    char *qtype_name_buffer[32770] = {[1] = "A", [2] = "NS", [3] = "MD", [4] = "MF", [5] = "CNAME", [6] = "SOA", [7] = "MB", [8] = "MG", [9] = "MR", [10] = "NULL", [11] = "WKS", [12] = "PTR", [13] = "HINFO", [14] = "MINFO", [15] = "MX", [16] = "TXT", [17] = "RP", [18] = "AFSDB", [19] = "X25", [20] = "ISDN", [21] = "RT", [22] = "NSAP", [23] = "NSAP-PTR", [24] = "SIG", [25] = "KEY", [26] = "PX", [27] = "GPOS", [28] = "AAAA", [29] = "LOC", [30] = "NXT", [31] = "EID", [32] = "NIMLOC", [33] = "SRV", [34] = "ATMA", [35] = "NAPTR", [36] = "KX", [37] = "CERT", [38] = "A6", [39] = "DNAME", [40] = "SINK", [41] = "OPT", [42] = "APL", [43] = "DS", [44] = "SSHFP", [45] = "IPSECKEY", [46] = "RRSIG", [47] = "NSEC", [48] = "DNSKEY", [49] = "DHCID", [50] = "NSEC3", [51] = "NSEC3PARAM", [52] = "TLSA", [53] = "SMIMEA", [55] = "HIP", [56] = "NINFO", [57] = "RKEY", [58] = "TALINK", [59] = "CDS", [60] = "CDNSKEY", [61] = "OPENPGPKEY", [62] = "CSYNC", [63] = "ZONEMD", [64] = "SVCB", [65] = "HTTPS", [66] = "DSYNC", [67] = "HHIT", [68] = "BRID", [69] = "UNECE", [70] = "ISO", [99] = "SPF", [100] = "UINFO", [101] = "UID", [102] = "GID", [103] = "UNSPEC", [104] = "NID", [105] = "L32", [106] = "L64", [107] = "LP", [108] = "EUI48", [109] = "EUI64", [128] = "NXNAME", [249] = "TKEY", [250] = "TSIG", [251] = "IXFR", [252] = "AXFR", [253] = "MAILB", [254] = "MAILA", [255] = "ANY", [256] = "URI", [257] = "CAA", [258] = "AVC", [259] = "DOA", [260] = "AMTRELAY", [261] = "RESINFO", [262] = "WALLET", [263] = "CLA", [264] = "IPN", [32768] = "TA", [32769] = "DLV"};

    struct tm local_timestamp;
    time_t timestamp = time(NULL);
    struct tm *result_timestamp = localtime_r(&timestamp, &local_timestamp);

    if (result_timestamp == NULL) {
        return;
    }

    int timestamp_buffer_max_length = 26;

    char timestamp_buffer[timestamp_buffer_max_length];

    char ipv6_address_buffer_nobraces[40];

    char client_address_representation[42];       //255.255.255.255 / [ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]

    const char *result_of_address_string;   //inet_ntop vracia const char

    int ipv_port;


    if (client_address->sa_family == AF_INET) {

        struct sockaddr_in *ipv4_address = (struct sockaddr_in *)client_address;
        result_of_address_string = inet_ntop(AF_INET, &ipv4_address->sin_addr, client_address_representation, sizeof(client_address_representation));

        ipv_port = ntohs(ipv4_address->sin_port);

    } else if (client_address->sa_family == AF_INET6){

        struct sockaddr_in6 *ipv6_address = (struct sockaddr_in6 *)client_address;

        bool v4_mapped_into_v6 = true;
        int pndex_of_zero_bytes;
        int start_of_v4_part;

        for (pndex_of_zero_bytes = 0; pndex_of_zero_bytes < 10; pndex_of_zero_bytes++) {
            if (ipv6_address->sin6_addr.s6_addr[pndex_of_zero_bytes] != 0) {
                v4_mapped_into_v6 = false;

                break;
            }
        }

        if (ipv6_address->sin6_addr.s6_addr[pndex_of_zero_bytes] == 255 && v4_mapped_into_v6 == true) {
            pndex_of_zero_bytes++;
        }
        else {
            v4_mapped_into_v6 = false;
        }

        if (ipv6_address->sin6_addr.s6_addr[pndex_of_zero_bytes] == 255 && v4_mapped_into_v6 == true) {
            pndex_of_zero_bytes++;

            start_of_v4_part = pndex_of_zero_bytes;
        }
        else {
            v4_mapped_into_v6 = false;
        }

        struct in_addr ipv4_mapped_ipv6;

        if (v4_mapped_into_v6 == true) {

            memcpy(&ipv4_mapped_ipv6, &ipv6_address->sin6_addr.s6_addr[start_of_v4_part], sizeof(ipv4_mapped_ipv6));
            result_of_address_string = inet_ntop(AF_INET, &ipv4_mapped_ipv6, client_address_representation, sizeof(client_address_representation));

        }
        else {
    
            result_of_address_string = inet_ntop(AF_INET6, &ipv6_address->sin6_addr, ipv6_address_buffer_nobraces, sizeof(ipv6_address_buffer_nobraces));

            if (result_of_address_string == NULL) {
                return;
            }

            snprintf(client_address_representation, sizeof(client_address_representation), "[%s]", ipv6_address_buffer_nobraces);

        }

        ipv_port = ntohs(ipv6_address->sin6_port);

    }
    else {
        return;
    }
    
    if (result_of_address_string == NULL) {
        return;
    }


    strftime(timestamp_buffer, sizeof(timestamp_buffer), "%Y-%m-%dT%H:%M:%S%z", &local_timestamp);

    char time_zone_part[3];
    strcpy(time_zone_part, timestamp_buffer + 22);
    snprintf(timestamp_buffer + 22, 4, ":%s", time_zone_part);

    char log_ready_buffer[256 * 4 + 1];

    if (question_parsed == true) {
        process_dns_qname_log(qname_log_buffer, qname_log_buffer_length, log_ready_buffer);
    }

    //hlbsie kontroly

    if (strcmp(verdict, "invalid") == 0) {

        if (question_parsed == true) {

            if (qtype_full >= 32770 || qtype_name_buffer[qtype_full] == NULL) {
                printf("%s %s:%d %s TYPE%d %s %s\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_full, verdict, rcode_name_buffer[response_code]);
                fflush(stdout);
            }
            else {
                printf("%s %s:%d %s %s %s %s\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_name_buffer[qtype_full], verdict, rcode_name_buffer[response_code]);
                fflush(stdout);
            }
        }
        else {
            printf("%s %s:%d - - %s %s\n", timestamp_buffer, client_address_representation, ipv_port, verdict, rcode_name_buffer[response_code]);
            fflush(stdout);
        }

    } 
    else if (strcmp(verdict,"dropped") == 0) {
        
        if (question_parsed == true) {

            if (qtype_full >= 32770 || qtype_name_buffer[qtype_full] == NULL) {
                printf("%s %s:%d %s TYPE%d %s -\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_full, verdict);
                fflush(stdout);
            }
            else {
                printf("%s %s:%d %s %s %s -\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_name_buffer[qtype_full], verdict);
                fflush(stdout);
            }
        }
        else {
            printf("%s %s:%d - - %s -\n", timestamp_buffer,client_address_representation, ipv_port, verdict);
            fflush(stdout);
        }
    
    } else if ((response_code < 0 || response_code >= 16|| rcode_name_buffer[response_code] == NULL) && (qtype_full >= 32770 || qtype_name_buffer[qtype_full] == NULL)) {
        printf("%s %s:%d %s TYPE%d %s RCODE%d\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_full, verdict, response_code);
        fflush(stdout);
    
    } else if (response_code < 0 || response_code >= 16|| rcode_name_buffer[response_code] == NULL) {
        printf("%s %s:%d %s %s %s RCODE%d\n", timestamp_buffer, client_address_representation, ipv_port, log_ready_buffer, qtype_name_buffer[qtype_full], verdict, response_code);
        fflush(stdout);
    
    } else if (qtype_full >= 32770 || qtype_name_buffer[qtype_full] == NULL ) {
        printf("%s %s:%d %s TYPE%d %s %s\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_full, verdict, rcode_name_buffer[response_code]);
        fflush(stdout);

    } else {
        printf("%s %s:%d %s %s %s %s\n", timestamp_buffer,client_address_representation, ipv_port, log_ready_buffer, qtype_name_buffer[qtype_full], verdict, rcode_name_buffer[response_code]);
        fflush(stdout);
    }

}