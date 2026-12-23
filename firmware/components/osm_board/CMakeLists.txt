idf_component_register(
    SRCS "osm_board_i2c.c" "osm_board_display.c" "osm_board_touch.c" "osm_board_led.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_lcd esp_lvgl_port esp_lcd_st77922 esp_lcd_touch_st7123 led_strip driver
    PRIV_REQUIRES esp_timer
)
