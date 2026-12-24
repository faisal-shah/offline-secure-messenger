/* Desktop simulator cooperative-slicing/task-watchdog stubs. */
#include "hal_coop.h"

void hal_cooperate(void) {}
void hal_cooperate_force(void) {}
void hal_wdt_subscribe_current(void) {}
void hal_wdt_unsubscribe_current(void) {}
void hal_wdt_feed(void) {}
bool hal_wdt_current_subscribed(void) { return false; }
