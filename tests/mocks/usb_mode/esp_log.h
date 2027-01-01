#ifndef MOCK_ESP_LOG_H
#define MOCK_ESP_LOG_H
#define ESP_LOG_NONE 0
#define ESP_LOGW(tag, fmt, ...) ((void)0)
#define ESP_LOGE(tag, fmt, ...) ((void)0)
void esp_log_level_set(const char *tag, int level);
#endif
