#pragma once
#include <unistd.h>

/* KSTUFF_DIAG_SLOW=1 pauses after each load marker so klog can flush it before a possible panic. */
#if KSTUFF_DIAG_SLOW
#define diag_settle(us) usleep(us)
#else
#define diag_settle(us) ((void)0)
#endif

/* Logs milliseconds since the first call and since the previous one. */
void load_stamp(const char* phase);
