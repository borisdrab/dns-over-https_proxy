#ifndef HASHTABLE_H
#define HASHTABLE_H

#include <stdbool.h>

#define SIZE_OF_HASHTABLE 10037     //zdoku v readme

typedef struct Hashtable_Entry{
    char *key_domain_name;

    struct Hashtable_Entry *next_record;
} Hashtable_Entry;

typedef struct Hashtable{         //struct 
    Hashtable_Entry **entries;
} Hashtable;


Hashtable *hashtable_inicialization(void);

unsigned int hashing_function(char *key_domain_name);

void hashtable_set(Hashtable *hashtable, char *key_domain_name);

bool hashtable_get(Hashtable *hashtable, char *key_domain_name);

void hashtable_free(Hashtable *hashtable);

#endif