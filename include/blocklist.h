#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stdbool.h>
#include "hashtable.h"

int processing_file (char **cli_blocklist, int cli_blocklist_count, Hashtable *blocklist_hashtable);

bool validation_blocking_domain_name(char *question_name, Hashtable *blocklist_hastable);

#endif