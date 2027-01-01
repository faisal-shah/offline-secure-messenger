#ifndef MOCK_FREERTOS_TASK_H
#define MOCK_FREERTOS_TASK_H

#include "FreeRTOS.h"

#define taskENTER_CRITICAL(mux) mock_critical_enter(mux)
#define taskEXIT_CRITICAL(mux) mock_critical_exit(mux)

#endif
