#ifndef ZONES_H
#define ZONES_H

#include <netinet/in.h>

typedef struct {
    char *owner;
    int time_to_live;
    char origin[255]; //'\0'
}ZoneEvidence;

typedef struct {

    char owner[255];
    long time_to_live;
    char type[255];

    char master_name[255];
    char responsible_name[255];
    long serial_number;
    long refresh;
    long retry;
    long expire;
    long minimum;

    char name_server_domain_name[255];

    int preference;
    char exchange[255];

    struct in_addr ipv4_address;

    struct in6_addr ipv6_address;

    char canonical_name[255];

}ZoneResRec;

int process_zonefile(char **cli_zone, int cli_zone_count, Hashtable *zone_hashtable);

#endif