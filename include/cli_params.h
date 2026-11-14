#ifndef CLI_PARAMS_H
#define CLI_PARAMS_H

#include <stdbool.h>

typedef struct {
    char *doh_url;
    int port;
    char *address;
    char **zone;
    int zone_count;
    char **blocklist;
    int blocklist_count;
    int timeout;

    bool insecure;
} ProgArgs;

bool preprocess_cli(int argc, char **argv);
int process_cli(int argc, char **argv, ProgArgs *args);

#endif