/* Host-test mock for FreeRTOS critical sections (pthread mutex backed). */
#ifndef MOCK_FREERTOS_H
#define MOCK_FREERTOS_H

#include <pthread.h>

typedef struct {
    pthread_mutex_t mutex;
} portMUX_TYPE;

#define portMUX_INITIALIZER_UNLOCKED { PTHREAD_MUTEX_INITIALIZER }

void mock_critical_enter(portMUX_TYPE *mux);
void mock_critical_exit(portMUX_TYPE *mux);

#endif
