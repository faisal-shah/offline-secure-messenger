#include "osm_board.h"
#include "osm_board_pins.h"

#include "led_strip.h"

#define LED_MAX_LEVEL 40   /* keep the status LED subtle */

static led_strip_handle_t s_strip;
static uint8_t s_r, s_g, s_b;
static bool s_valid;

esp_err_t osm_board_led_init(void)
{
    const led_strip_config_t strip_cfg = {
        .strip_gpio_num = OSM_RGB_LED,
        .max_leds = 1,
        .led_model = LED_MODEL_WS2812,
        .color_component_format = LED_STRIP_COLOR_COMPONENT_FMT_GRB,
    };
    const led_strip_rmt_config_t rmt_cfg = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = 10 * 1000 * 1000,
    };
    esp_err_t err = led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &s_strip);
    if (err != ESP_OK) {
        s_strip = NULL;
        s_valid = false;
        return err;
    }
    err = led_strip_clear(s_strip);
    if (err == ESP_OK) {
        s_r = s_g = s_b = 0;
        s_valid = true;
    } else {
        s_valid = false;
    }
    return err;
}

void osm_board_led_set(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_strip) return;
    uint8_t rv = (uint8_t)((uint32_t)r * LED_MAX_LEVEL / 255);
    uint8_t gv = (uint8_t)((uint32_t)g * LED_MAX_LEVEL / 255);
    uint8_t bv = (uint8_t)((uint32_t)b * LED_MAX_LEVEL / 255);
    if (s_valid && rv == s_r && gv == s_g && bv == s_b)
        return;
    if (led_strip_set_pixel(s_strip, 0, rv, gv, bv) != ESP_OK)
        return;
    if (led_strip_refresh(s_strip) != ESP_OK)
        return;
    s_r = rv;
    s_g = gv;
    s_b = bv;
    s_valid = true;
}
