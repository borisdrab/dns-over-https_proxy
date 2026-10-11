#ifndef COMMUNICATION_H
#define COMMUNICATION_H

#include "cli_params.h"

enum DnsResponseCode {
    NOERROR = 0,
    FORMERR = 1,
    SERVFAIL = 2,
    NXDOMAIN = 3,
    NOTIMP = 4,
    REFUSED = 5,
};

int communicate(ProgArgs *args);

#endif