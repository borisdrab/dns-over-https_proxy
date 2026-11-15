#include <stdio.h>

#include "error_codes.h"
#include "zones.h"

int process_zonefile(char **cli_zone, int cli_zone_count) {

    for (int index = 0; index < cli_zone_count; index++) {
        FILE *txt_zone_file = fopen(cli_zone[index], "r");

        if (txt_zone_file == NULL) {
            fprintf(stderr, "%s:0: failed to open the zone file\n", cli_zone[index]);
            return EX_CONFIG;
        }

        fclose(txt_zone_file);

    }
    return 0;
}
