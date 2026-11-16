/*
* Hashtable implementation inspired by:
* https://benhoyt.com/writings/hash-table-in-c/
* https://www.youtube.com/watch?v=wg8hZxMRwcw
*
* Hash function reused from my previous IFJ project
*/

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "hashtable.h"


Hashtable *hashtable_inicialization(void) {
    Hashtable *hashtable = malloc(sizeof(Hashtable) * 1);

    if (hashtable == NULL) {
        return NULL;
    }

    hashtable->entries = malloc(sizeof(Hashtable_Entry *) * SIZE_OF_HASHTABLE);
    if (hashtable->entries == NULL) {
        free(hashtable);
        return NULL;
    }

    for (int elem_in_hashtable = 0; elem_in_hashtable < SIZE_OF_HASHTABLE; elem_in_hashtable++) {
        hashtable->entries[elem_in_hashtable] = NULL;
    }

    return hashtable;
}

unsigned int hashing_function(char *key_domain_name) {
    uint32_t hash_value = 0;
    unsigned char *ptr_on_actual_char;

    for (ptr_on_actual_char = (unsigned char*)key_domain_name; *ptr_on_actual_char != '\0'; ptr_on_actual_char++) {
        hash_value = (65599 * hash_value + *ptr_on_actual_char) % SIZE_OF_HASHTABLE;        // ifj hash
    }

    return hash_value;
}

void hashtable_set(Hashtable *hashtable, char *key_domain_name) {
    int bucket = hashing_function(key_domain_name);

    Hashtable_Entry *entry_to_table = hashtable->entries[bucket];

    if (entry_to_table == NULL) {

        entry_to_table = malloc(sizeof(Hashtable_Entry) * 1);

        if (entry_to_table == NULL) {
            return;
        }

        entry_to_table->key_domain_name = malloc(strlen(key_domain_name) + 1);
        if (entry_to_table->key_domain_name == NULL) {
            free(entry_to_table);
            return;
        }

        strcpy(entry_to_table->key_domain_name, key_domain_name);

        entry_to_table->next_record = NULL;

        hashtable->entries[bucket] = entry_to_table;

    }
    else {
        Hashtable_Entry *previous_record;


        while (entry_to_table != NULL) {
            if (strcmp(entry_to_table->key_domain_name, key_domain_name) == 0) {

                return;
            }

            previous_record = entry_to_table;

            entry_to_table = entry_to_table->next_record;

        }

        entry_to_table = malloc(sizeof(Hashtable_Entry));

        if (entry_to_table == NULL) {
            return;
        }

        entry_to_table->key_domain_name = malloc(strlen(key_domain_name) + 1);
        if (entry_to_table->key_domain_name == NULL) {
            free(entry_to_table);
            return;
        }
        strcpy(entry_to_table->key_domain_name, key_domain_name);

        entry_to_table->next_record = NULL;

        previous_record->next_record = entry_to_table;


    }
}

bool hashtable_get(Hashtable *hashtable, char *key_domain_name) {
    int bucket = hashing_function(key_domain_name);

    Hashtable_Entry *entry_to_table = hashtable->entries[bucket];

    if (entry_to_table == NULL) {
        return false;
    }
    else {
        while(entry_to_table != NULL) {

            if (strcmp(entry_to_table->key_domain_name, key_domain_name) == 0) {
                return true;
            }

            entry_to_table = entry_to_table->next_record;
        }

        return false;
    }

}

void hashtable_free(Hashtable *hashtable) {

    if (hashtable == NULL) {
        return;
    }


    Hashtable_Entry *current_element, *next_element;

    for (int elem_in_hashtable = 0; elem_in_hashtable < SIZE_OF_HASHTABLE; elem_in_hashtable++) {
        current_element = hashtable->entries[elem_in_hashtable];

        while(current_element != NULL){

            next_element = current_element->next_record;
            free(current_element->key_domain_name);
            free(current_element);
            current_element = next_element;

        }
    }

    free(hashtable->entries);
    free(hashtable);
}