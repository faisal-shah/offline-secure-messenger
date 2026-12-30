#pragma once

/*
 * GPIO map of the LCDwiki ES3C35P / Hosyond ESP32-S3 3.5" touch board
 * (ESP32-S3R8, 8 MB octal PSRAM, 16 MB QSPI flash, 320x480 ST77922 QSPI panel
 * with integrated Sitronix ST7123 touch controller).
 */

#include "driver/gpio.h"

/* LCD, ST77922 over QSPI. Reset is tied to CHIP_PU (no GPIO). */
#define OSM_LCD_CS          GPIO_NUM_10
#define OSM_LCD_CLK         GPIO_NUM_12
#define OSM_LCD_D0          GPIO_NUM_11
#define OSM_LCD_D1          GPIO_NUM_13
#define OSM_LCD_D2          GPIO_NUM_14
#define OSM_LCD_D3          GPIO_NUM_9
#define OSM_LCD_BACKLIGHT   GPIO_NUM_41     /* active HIGH */
#define OSM_LCD_TE          GPIO_NUM_42

/* Shared I2C bus: touch (0x55), ES8311 codec (0x18), expansion header */
#define OSM_I2C_SDA         GPIO_NUM_38
#define OSM_I2C_SCL         GPIO_NUM_39

/* Touch controller (Sitronix ST7123 register map at 0x55) */
#define OSM_TOUCH_RST       GPIO_NUM_48     /* active low */
#define OSM_TOUCH_INT       GPIO_NUM_47     /* active-low touch interrupt / smart wake */

/* WS2812 RGB status LED, colour order GRB */
#define OSM_RGB_LED         GPIO_NUM_40

/* microSD 4-bit SDMMC slot 1: encrypted message archive (/sdcard) */
#define OSM_SD_CLK          GPIO_NUM_5
#define OSM_SD_CMD          GPIO_NUM_4
#define OSM_SD_D0           GPIO_NUM_6
#define OSM_SD_D1           GPIO_NUM_7
#define OSM_SD_D2           GPIO_NUM_2
#define OSM_SD_D3           GPIO_NUM_3

/* Misc board peripherals (unused by the messenger firmware) */
#define OSM_I2S_MCLK        GPIO_NUM_17
#define OSM_I2S_BCLK        GPIO_NUM_18
#define OSM_I2S_WS          GPIO_NUM_21
#define OSM_I2S_DOUT        GPIO_NUM_15
#define OSM_I2S_DIN         GPIO_NUM_16
#define OSM_AMP_ENABLE      GPIO_NUM_1      /* amplifier on when LOW */
#define OSM_BOOT_BUTTON     GPIO_NUM_0      /* active low */
#define OSM_BATTERY_ADC     GPIO_NUM_8      /* ADC1_CH7 */
