#include "osm_board.h"
#include "osm_board_pins.h"

#include "led_strip.h"

#define LED_MAX_LEVEL 40   /* keep the status LED subtle */

static led_strip_handle_t s_strip;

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
        return err;
    }
    return led_strip_clear(s_strip);
}

void osm_board_led_set(uint8_t r, uint8_t g, uint8_t b)
{
    if (!s_strip) return;
    led_strip_set_pixel(s_strip, 0,
                        (uint32_t)r * LED_MAX_LEVEL / 255,
                        (uint32_t)g * LED_MAX_LEVEL / 255,
                        (uint32_t)b * LED_MAX_LEVEL / 255);
    led_strip_refresh(s_strip);
}
