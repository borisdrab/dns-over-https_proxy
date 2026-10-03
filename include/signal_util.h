#ifndef SIGNAL_UTIL_H
#define SIGNAL_UTIL_H

#include <signal.h>

extern volatile sig_atomic_t shutdown_flag;

void handle_signal_interrupt(int signumber);

#endif