#include "freertos/FreeRTOS.h"

void mock_critical_enter(portMUX_TYPE *mux)
{
    pthread_mutex_lock(&mux->mutex);
}

void mock_critical_exit(portMUX_TYPE *mux)
{
    pthread_mutex_unlock(&mux->mutex);
}
