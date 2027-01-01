/* Host-side stress tests for the one-shot USB-OTG watchdog/disarm race.
 * Compiles firmware/main/usb_mode.c against small ESP-IDF mocks. */
#include "usb_mode.h"
#include "esp_timer.h"
#include "nvs.h"
#include "usb_composite.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct mock_esp_timer {
    esp_timer_cb_t callback;
    void *arg;
    bool active;
    bool exists;
};

static struct mock_esp_timer g_timer;
static int64_t g_now_ms = 5000;
static int g_restarts;
static bool g_fire_on_stop;
static bool g_disarm_on_restart;
static bool g_disarm_on_restart_result;
static bool g_nvs_present;
static uint32_t g_nvs_value;
static int g_phy_takeovers;
static bool g_composite_ok = true;
static uint32_t g_usj_intr_enabled;

bool usb_composite_init(void)
{
    return g_composite_ok;
}

void esp_log_level_set(const char *tag, int level)
{
    (void)tag;
    (void)level;
}

void esp_restart(void)
{
    if (g_disarm_on_restart) {
        g_disarm_on_restart = false;
        /* Simulate a concurrent CANCEL arriving after the watchdog committed
         * to restart but before esp_restart() actually resets the chip. */
        g_disarm_on_restart_result = usb_mode_disarm();
    }
    g_restarts++;
}

esp_err_t esp_timer_create(const esp_timer_create_args_t *args,
                           esp_timer_handle_t *out)
{
    assert(args && out);
    assert(!g_timer.exists);
    memset(&g_timer, 0, sizeof(g_timer));
    g_timer.callback = args->callback;
    g_timer.arg = args->arg;
    g_timer.exists = true;
    *out = &g_timer;
    return ESP_OK;
}

esp_err_t esp_timer_start_periodic(esp_timer_handle_t timer, uint64_t period)
{
    assert(timer == &g_timer && period > 0);
    g_timer.active = true;
    return ESP_OK;
}

esp_err_t esp_timer_stop(esp_timer_handle_t timer)
{
    assert(timer == &g_timer);
    bool was_active = g_timer.active;
    g_timer.active = false;
    if (was_active && g_fire_on_stop && g_timer.callback) {
        /* Simulate the timer task having already dispatched the callback at
         * the exact boundary when disarm tears the timer down. */
        g_timer.callback(g_timer.arg);
    }
    return ESP_OK;
}

esp_err_t esp_timer_delete(esp_timer_handle_t timer)
{
    assert(timer == &g_timer);
    g_timer.active = false;
    g_timer.exists = false;
    return ESP_OK;
}

int64_t esp_timer_get_time(void)
{
    return g_now_ms * 1000LL;
}

void usb_serial_jtag_ll_phy_enable_external(bool enable) { (void)enable; }
void usb_serial_jtag_ll_phy_enable_pad(bool enable) { (void)enable; }
uint32_t usb_serial_jtag_ll_get_intr_ena_status(void)
{
    return g_usj_intr_enabled;
}
void usb_serial_jtag_ll_disable_intr_mask(uint32_t mask)
{
    g_usj_intr_enabled &= ~mask;
}
void usb_serial_jtag_ll_ena_intr_mask(uint32_t mask)
{
    g_usj_intr_enabled |= mask;
}
void usb_serial_jtag_ll_clr_intsts_mask(uint32_t mask) { (void)mask; }

esp_err_t nvs_open(const char *ns, int mode, nvs_handle_t *out)
{
    (void)ns;
    (void)mode;
    *out = 1;
    return ESP_OK;
}

esp_err_t nvs_get_u32(nvs_handle_t h, const char *key, uint32_t *out)
{
    (void)h;
    (void)key;
    if (!g_nvs_present) return ESP_ERR_NVS_NOT_FOUND;
    *out = g_nvs_value;
    return ESP_OK;
}

esp_err_t nvs_set_u32(nvs_handle_t h, const char *key, uint32_t value)
{
    (void)h;
    (void)key;
    g_nvs_present = true;
    g_nvs_value = value;
    return ESP_OK;
}

esp_err_t nvs_erase_key(nvs_handle_t h, const char *key)
{
    (void)h;
    (void)key;
    if (!g_nvs_present) return ESP_ERR_NVS_NOT_FOUND;
    g_nvs_present = false;
    return ESP_OK;
}

esp_err_t nvs_commit(nvs_handle_t h) { (void)h; return ESP_OK; }
void nvs_close(nvs_handle_t h) { (void)h; }

static void boot_one_shot(void)
{
    g_nvs_present = true;
    g_nvs_value = 30;
    g_now_ms = 1000;
    assert(usb_mode_boot_check());
    assert(usb_mode_is_active() && usb_mode_is_one_shot());
    assert(usb_mode_timeout_ms() == 30000);
    assert(usb_mode_start_after_app());
    assert(g_timer.active && g_timer.exists);
    g_phy_takeovers++;
}

int main(void)
{
    /* Stress disarm around the exact expiration boundary: the timer callback
     * fires synchronously from esp_timer_stop() as if it had already been
     * dispatched on the timer task. Disarm clears the one-shot state first,
     * so the callback must not reboot the board. */
    for (int i = 0; i < 500; i++) {
        boot_one_shot();
        int before = g_restarts;
        g_fire_on_stop = true;
        g_now_ms += 30000 + (i % 5) - 2;
        assert(usb_mode_disarm());
        assert(g_restarts == before);
        assert(!usb_mode_is_one_shot());
        assert(!usb_mode_is_armed());
        assert(usb_mode_timeout_ms() == 0);
        assert(!g_timer.active && !g_timer.exists);
        g_fire_on_stop = false;
    }

    /* Normal activity and timeout path. */
    boot_one_shot();
    g_fire_on_stop = false;
    int restarts_before = g_restarts;
    g_now_ms += 29999;
    g_timer.callback(g_timer.arg);
    assert(g_restarts == restarts_before);
    usb_mode_note_activity();
    g_now_ms += 29999;
    g_timer.callback(g_timer.arg);
    assert(g_restarts == restarts_before);
    assert(usb_mode_is_one_shot());
    g_now_ms += 1;
    g_disarm_on_restart = true;
    g_disarm_on_restart_result = true;
    g_timer.callback(g_timer.arg);
    assert(g_restarts == restarts_before + 1);
    /* Disarm must fail once the watchdog committed to restart. */
    assert(!g_disarm_on_restart_result);
    assert(!usb_mode_is_one_shot());
    g_timer.callback(g_timer.arg);
    assert(g_restarts == restarts_before + 1);
    assert(!usb_mode_disarm());
    assert(g_phy_takeovers == 501);

    /* Composite init failure in default-on mode must restore the USJ PHY and
     * the exact interrupt-enable mask so the debug console remains usable. */
    g_nvs_present = false;
    g_usj_intr_enabled = 0x18u;
    assert(usb_mode_boot_check());
    assert(usb_mode_is_active() && !usb_mode_is_one_shot());
    g_composite_ok = false;
    assert(!usb_mode_start_after_app());
    assert(!usb_mode_is_active());
    assert(g_usj_intr_enabled == 0x18u);
    /* A later successful start masks USJ interrupts while OTG owns the PHY. */
    g_composite_ok = true;
    assert(usb_mode_boot_check());
    assert(usb_mode_start_after_app());
    assert(usb_mode_is_active());
    assert(g_usj_intr_enabled == 0u);

    printf("USB_MODE_TESTS_PASSED\n");
    return 0;
}
