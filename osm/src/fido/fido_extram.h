#ifndef FIDO_EXTRAM_H
#define FIDO_EXTRAM_H

/* Place large FIDO state buffers in the ESP32-S3 external PSRAM BSS segment
 * on firmware builds (matching g_app in app.c); no-op on the desktop. */
#ifdef OSM_MCU_BUILD
#include "esp_attr.h"
#define FIDO_EXT_RAM_BSS EXT_RAM_BSS_ATTR
#else
#define FIDO_EXT_RAM_BSS
#endif

#endif /* FIDO_EXTRAM_H */
