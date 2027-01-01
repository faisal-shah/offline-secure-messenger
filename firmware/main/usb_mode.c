/* One-shot/recovering USB-OTG activation and keepalive watchdog. */
#include "usb_mode.h"
#include "sdkconfig.h"
#include "usb_composite.h"

#if CONFIG_OSM_USB_OTG

#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "hal/usb_serial_jtag_ll.h"
#if CONFIG_PM_ENABLE
#include "esp_pm.h"
#endif
#include "nvs.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define USB_MODE_NVS_NS "osmusb"
#define USB_MODE_NVS_KEY "otg_once"
#define USB_MODE_DEFAULT_TIMEOUT_S 180u
#define USB_MODE_MIN_TIMEOUT_S 30u
#define USB_MODE_MAX_TIMEOUT_S 3600u
#define USB_MODE_WD_PERIOD_US 1000000LL

static bool s_active;
static bool s_usb_attached;
static bool s_one_shot;
static bool s_wd_restarting;
static uint32_t s_timeout_s;
static esp_timer_handle_t s_wd_timer;
static uint32_t s_last_activity_ms;
static portMUX_TYPE s_mode_mux = portMUX_INITIALIZER_UNLOCKED;
#if CONFIG_PM_ENABLE
static esp_pm_lock_handle_t s_pm_lock;
static bool s_pm_lock_held;
#endif

static bool usb_mode_wd_due_locked(uint32_t now_ms)
{
    if (!s_one_shot || s_timeout_s == 0) return false;
    return (uint32_t)(now_ms - s_last_activity_ms) >=
           s_timeout_s * 1000u;
}

static void usb_mode_wd_cb(void *arg)
{
    (void)arg;
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000LL);
    taskENTER_CRITICAL(&s_mode_mux);
    bool due = usb_mode_wd_due_locked(now);
    taskEXIT_CRITICAL(&s_mode_mux);
    if (!due) return;

    /* Re-check immediately before restarting: usb_mode_disarm() may have
     * cleared the one-shot state while this callback was scheduled. */
    taskENTER_CRITICAL(&s_mode_mux);
    now = (uint32_t)(esp_timer_get_time() / 1000LL);
    due = usb_mode_wd_due_locked(now);
    if (due) {
        s_one_shot = false;
        s_timeout_s = 0;
        s_wd_restarting = true;
    }
    taskEXIT_CRITICAL(&s_mode_mux);
    if (due) {
        /* One-shot NVS flag was already cleared at early boot, so the next
         * boot returns to normal USB-Serial/JTAG mode. */
        esp_restart();
    }
}

/* Route the internal FSLS PHY back to USB-Serial/JTAG. RTCCNTL USB PHY mux
 * bits survive a software reset, so a dev boot after one-shot composite mode
 * must restore this before the USJ console can enumerate again. */
static bool s_usj_irq_mask_saved;
static uint32_t s_usj_irq_ena;

static void usb_mode_restore_usj_phy(void)
{
    usb_serial_jtag_ll_phy_enable_external(false);
    usb_serial_jtag_ll_phy_enable_pad(true);
    if (s_usj_irq_mask_saved) {
        /* Restore the exact USJ interrupt enables that were active before
         * the OTG takeover so a failed composite init leaves the debug
         * console functional instead of masked until reset. */
        usb_serial_jtag_ll_disable_intr_mask(USB_SERIAL_JTAG_LL_INTR_MASK);
        usb_serial_jtag_ll_clr_intsts_mask(USB_SERIAL_JTAG_LL_INTR_MASK);
        usb_serial_jtag_ll_ena_intr_mask(s_usj_irq_ena);
        s_usj_irq_mask_saved = false;
    }
}

static void usb_mode_takeover_phy(void)
{
    /* Route the internal FSLS PHY to the USB-OTG wrapper instead of USJ.
     * The shared pads must stay enabled (TinyUSB's PHY driver does not set
     * usb_pad_enable); gate off USJ interrupts so it cannot consume events. */
    s_usj_irq_ena = usb_serial_jtag_ll_get_intr_ena_status();
    s_usj_irq_mask_saved = true;
    usb_serial_jtag_ll_phy_enable_external(true);
    usb_serial_jtag_ll_phy_enable_pad(true);
    usb_serial_jtag_ll_disable_intr_mask(USB_SERIAL_JTAG_LL_INTR_MASK);
    usb_serial_jtag_ll_clr_intsts_mask(USB_SERIAL_JTAG_LL_INTR_MASK);
}

bool usb_mode_boot_check(void)
{
    s_active = false;
    s_usb_attached = false;
    s_one_shot = false;
    s_wd_restarting = false;
    s_timeout_s = 0;

    nvs_handle_t h;
    if (nvs_open(USB_MODE_NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        uint32_t sec = 0;
        if (nvs_get_u32(h, USB_MODE_NVS_KEY, &sec) == ESP_OK) {
            /* Clear the one-shot flag before USB init and verify it persisted;
             * if clearing fails stay in USB-Serial/JTAG mode rather than risk a
             * loop that never returns to the dev console. */
            esp_err_t erase_err = nvs_erase_key(h, USB_MODE_NVS_KEY);
            esp_err_t commit_err = (erase_err == ESP_OK) ? nvs_commit(h)
                                                          : erase_err;
            if (erase_err == ESP_OK && commit_err == ESP_OK) {
                s_active = true;
                s_one_shot = true;
                s_timeout_s = (sec >= USB_MODE_MIN_TIMEOUT_S &&
                               sec <= USB_MODE_MAX_TIMEOUT_S)
                                  ? sec : USB_MODE_DEFAULT_TIMEOUT_S;
            }
        }
        nvs_close(h);
    }
#if CONFIG_OSM_USB_OTG_DEFAULT_ON
    if (!s_active) {
        s_active = true;
        s_one_shot = false;
        s_timeout_s = 0;
    }
#endif
    if (!s_active)
        usb_mode_restore_usj_phy();
    return s_active;
}

bool usb_mode_is_active(void)
{
    return s_active;
}

bool usb_mode_is_attached(void)
{
    return s_active && s_usb_attached;
}

void usb_mode_set_attached(bool attached)
{
    bool changed = false;
    taskENTER_CRITICAL(&s_mode_mux);
    if (!s_active) {
        s_usb_attached = false;
    } else if (attached != s_usb_attached) {
        s_usb_attached = attached;
        changed = true;
    }
    taskEXIT_CRITICAL(&s_mode_mux);
    if (!changed) return;
#if CONFIG_PM_ENABLE
    if (attached) {
        if (s_pm_lock && !s_pm_lock_held) {
            if (esp_pm_lock_acquire(s_pm_lock) == ESP_OK)
                s_pm_lock_held = true;
            else
                ESP_LOGW("usb_mode", "Could not acquire USB-OTG PM lock on attach");
        }
    } else if (s_pm_lock && s_pm_lock_held) {
        esp_pm_lock_release(s_pm_lock);
        s_pm_lock_held = false;
    }
#endif
}

bool usb_mode_is_one_shot(void)
{
    taskENTER_CRITICAL(&s_mode_mux);
    bool one_shot = s_active && s_one_shot;
    taskEXIT_CRITICAL(&s_mode_mux);
    return one_shot;
}

uint32_t usb_mode_timeout_ms(void)
{
    taskENTER_CRITICAL(&s_mode_mux);
    uint32_t ms = (s_active && s_one_shot) ? s_timeout_s * 1000u : 0u;
    taskEXIT_CRITICAL(&s_mode_mux);
    return ms;
}

bool usb_mode_arm_one_shot(uint32_t seconds)
{
    if (seconds < USB_MODE_MIN_TIMEOUT_S || seconds > USB_MODE_MAX_TIMEOUT_S)
        return false;
    nvs_handle_t h;
    if (nvs_open(USB_MODE_NVS_NS, NVS_READWRITE, &h) != ESP_OK)
        return false;
    esp_err_t rc = nvs_set_u32(h, USB_MODE_NVS_KEY, seconds);
    if (rc == ESP_OK) rc = nvs_commit(h);
    nvs_close(h);
    return rc == ESP_OK;
}

bool usb_mode_disarm(void)
{
    /* Cancel an active in-run one-shot watchdog as well as any pending NVS
     * flag; the flag was consumed at boot so NVS erase alone is a no-op.
     * Clear the state under the lock BEFORE stopping/deleting the timer so a
     * callback already running cannot see the stale one-shot timeout and
     * reboot the board after a successful cancel. */
    esp_timer_handle_t timer = NULL;
    taskENTER_CRITICAL(&s_mode_mux);
    if (s_wd_restarting) {
        /* The watchdog callback already committed to esp_restart() after
         * releasing the lock; cancellation can no longer succeed. */
        taskEXIT_CRITICAL(&s_mode_mux);
        return false;
    }
    if (s_active && s_one_shot) {
        s_one_shot = false;
        s_timeout_s = 0;
        timer = s_wd_timer;
        s_wd_timer = NULL;
    }
    taskEXIT_CRITICAL(&s_mode_mux);
    if (timer) {
        (void)esp_timer_stop(timer);
        (void)esp_timer_delete(timer);
    }
    nvs_handle_t h;
    if (nvs_open(USB_MODE_NVS_NS, NVS_READWRITE, &h) != ESP_OK)
        return false;
    esp_err_t rc = nvs_erase_key(h, USB_MODE_NVS_KEY);
    if (rc == ESP_ERR_NVS_NOT_FOUND) rc = ESP_OK;
    if (rc == ESP_OK) rc = nvs_commit(h);
    nvs_close(h);
    return rc == ESP_OK;
}

bool usb_mode_is_armed(void)
{
    taskENTER_CRITICAL(&s_mode_mux);
    bool active_one_shot = s_active && s_one_shot;
    taskEXIT_CRITICAL(&s_mode_mux);
    if (active_one_shot) return true;
    nvs_handle_t h;
    if (nvs_open(USB_MODE_NVS_NS, NVS_READONLY, &h) != ESP_OK)
        return false;
    uint32_t sec = 0;
    esp_err_t rc = nvs_get_u32(h, USB_MODE_NVS_KEY, &sec);
    nvs_close(h);
    return rc == ESP_OK;
}

void usb_mode_note_activity(void)
{
    uint32_t now = (uint32_t)(esp_timer_get_time() / 1000LL);
    taskENTER_CRITICAL(&s_mode_mux);
    if (s_active && s_one_shot) s_last_activity_ms = now;
    taskEXIT_CRITICAL(&s_mode_mux);
}

bool usb_mode_start_after_app(void)
{
    if (!s_active) return false;
    if (s_one_shot) {
        esp_timer_create_args_t args = {
            .callback = usb_mode_wd_cb,
            .arg = NULL,
            .dispatch_method = ESP_TIMER_TASK,
            .name = "usb_mode_wd",
        };
        if (s_wd_timer || esp_timer_create(&args, &s_wd_timer) != ESP_OK) {
            /* Fail safe: without a timeout watchdog do not take over the PHY. */
            s_active = false;
            usb_mode_restore_usj_phy();
            return false;
        }
        taskENTER_CRITICAL(&s_mode_mux);
        s_last_activity_ms = (uint32_t)(esp_timer_get_time() / 1000LL);
        taskEXIT_CRITICAL(&s_mode_mux);
    }
#if CONFIG_PM_ENABLE
    /* Create the USB-OTG no-light-sleep lock before taking over the PHY so a
     * lock failure leaves USB-Serial/JTAG intact. It is acquired only while
     * a host is actually mounted/attached (see usb_mode_set_attached) so a
     * battery-only production unit can still enter automatic light sleep. */
    if (esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "usb_otg",
                           &s_pm_lock) != ESP_OK) {
        s_pm_lock = NULL;
        ESP_LOGE("usb_mode", "Could not create USB-OTG PM lock");
        if (s_one_shot) esp_restart();
        if (s_wd_timer) {
            esp_timer_delete(s_wd_timer);
            s_wd_timer = NULL;
        }
        s_active = false;
        usb_mode_restore_usj_phy();
        return false;
    }
    s_pm_lock_held = false;
#endif
    usb_mode_takeover_phy();
    esp_log_level_set("*", ESP_LOG_NONE);
    if (!usb_composite_init()) {
        ESP_LOGE("usb_mode", "USB composite init failed");
#if CONFIG_PM_ENABLE
        if (s_pm_lock && s_pm_lock_held) {
            esp_pm_lock_release(s_pm_lock);
            s_pm_lock_held = false;
        }
        if (s_pm_lock) {
            esp_pm_lock_delete(s_pm_lock);
            s_pm_lock = NULL;
        }
#endif
        if (s_wd_timer) {
            esp_timer_delete(s_wd_timer);
            s_wd_timer = NULL;
        }
        s_active = false;
        if (s_one_shot) esp_restart();
        usb_mode_restore_usj_phy();
        return false;
    }
    if (s_one_shot && s_wd_timer) {
        if (esp_timer_start_periodic(s_wd_timer, USB_MODE_WD_PERIOD_US) != ESP_OK) {
            esp_timer_handle_t timer = NULL;
            taskENTER_CRITICAL(&s_mode_mux);
            timer = s_wd_timer;
            s_wd_timer = NULL;
            s_one_shot = false;
            s_timeout_s = 0;
            taskEXIT_CRITICAL(&s_mode_mux);
            if (timer) esp_timer_delete(timer);
            esp_restart();
        }
    }
    return true;
}

#else /* !CONFIG_OSM_USB_OTG */

bool usb_mode_boot_check(void) { return false; }
bool usb_mode_is_active(void) { return false; }
bool usb_mode_is_attached(void) { return false; }
void usb_mode_set_attached(bool attached) { (void)attached; }
bool usb_mode_is_one_shot(void) { return false; }
uint32_t usb_mode_timeout_ms(void) { return 0; }
bool usb_mode_arm_one_shot(uint32_t seconds) { (void)seconds; return false; }
bool usb_mode_disarm(void) { return false; }
bool usb_mode_is_armed(void) { return false; }
bool usb_mode_start_after_app(void) { return false; }
void usb_mode_note_activity(void) {}

#endif
