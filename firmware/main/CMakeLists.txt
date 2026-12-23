cmake_minimum_required(VERSION 3.16)

set(OSM_SRC "${CMAKE_CURRENT_LIST_DIR}/../../osm/src")
set(OSM_LFS "${CMAKE_CURRENT_LIST_DIR}/../../osm/littlefs")

set(OSM_APP_SOURCES
    "${OSM_SRC}/app.c"
    "${OSM_SRC}/crypto.c"
    "${OSM_SRC}/tweetnacl.c"
    "${OSM_SRC}/data/contacts.c"
    "${OSM_SRC}/data/identity.c"
    "${OSM_SRC}/data/device.c"
    "${OSM_SRC}/data/messages.c"
    "${OSM_SRC}/data/locked_inbox.c"
    "${OSM_SRC}/security/lock.c"
    "${OSM_SRC}/security/secure_storage.c"
    "${OSM_SRC}/screens/scr_assign_key.c"
    "${OSM_SRC}/screens/scr_contacts.c"
    "${OSM_SRC}/screens/scr_conversation.c"
    "${OSM_SRC}/screens/scr_inbox.c"
    "${OSM_SRC}/screens/scr_key_exchange.c"
    "${OSM_SRC}/screens/scr_setup.c"
    "${OSM_SRC}/screens/scr_time.c"
    "${OSM_SRC}/screens/scr_hosts.c"
    "${OSM_SRC}/screens/scr_diag.c"
    "${OSM_SRC}/screens/scr_sd.c"
    "${OSM_SRC}/screens/scr_outbox.c"
    "${OSM_SRC}/screens/scr_lock.c"
    "${OSM_SRC}/screens/scr_update.c"
    "${OSM_SRC}/screens/ui_common.c"
    "${OSM_SRC}/fw_update.c"
    "${OSM_SRC}/transport/transport_common.c"
    "${OSM_SRC}/hal/hal_time_util.c"
    "${OSM_SRC}/version.c"
)

set(OSM_QEMU_SRCS "")
if(CONFIG_OSM_QEMU_TEST)
    list(APPEND OSM_APP_SOURCES "transport_qemu.c")
    list(APPEND OSM_QEMU_SRCS "qemu_test.c")
else()
    list(APPEND OSM_APP_SOURCES "${OSM_SRC}/transport/transport_ble_nimble.c")
endif()
if(CONFIG_OSM_DEBUG_UI)
    list(APPEND OSM_QEMU_SRCS "debug_ui.c" "low_power.c")
endif()

idf_component_register(
    SRCS "main.c"
         "hal_storage_flash.c"
         "hal_rng_esp.c"
         "hal_log_esp.c"
         "hal_time_esp.c"
         "hal_id_esp.c"
         "hal_diag_esp.c"
         "hal_secret_esp.c"
         "hal_sd_esp.c"
         "hal_battery_esp.c"
         "hal_power_esp.c"
         "hal_ota_esp.c"
         ${OSM_QEMU_SRCS}
         ${OSM_APP_SOURCES}
         "${OSM_LFS}/lfs.c"
         "${OSM_LFS}/lfs_util.c"
    INCLUDE_DIRS "."
    REQUIRES osm_board lvgl bt nvs_flash esp_partition esp_timer esp_system heap esp_app_format bootloader_support sdmmc fatfs esp_driver_sdmmc esp_adc esp_pm esp_driver_usb_serial_jtag
    PRIV_REQUIRES esp_hw_support esp_common app_update efuse spi_flash
)

file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/../../VERSION" OSM_VERSION_STR LIMIT_COUNT 1)
string(STRIP "${OSM_VERSION_STR}" OSM_VERSION_STR)
if(NOT OSM_VERSION_STR)
    set(OSM_VERSION_STR "0.2.0")
endif()
file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/../../SECURITY_VERSION" OSM_APP_SECURE_VERSION LIMIT_COUNT 1)
string(STRIP "${OSM_APP_SECURE_VERSION}" OSM_APP_SECURE_VERSION)
if(NOT OSM_APP_SECURE_VERSION)
    set(OSM_APP_SECURE_VERSION "1")
endif()

execute_process(
    COMMAND git rev-parse --short HEAD
    WORKING_DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/../.."
    OUTPUT_VARIABLE OSM_GIT_HASH
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT OSM_GIT_HASH)
    set(OSM_GIT_HASH "dev")
endif()
execute_process(
    COMMAND git status --porcelain --untracked-files=no
    WORKING_DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/../.."
    OUTPUT_VARIABLE OSM_GIT_DIRTY
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(OSM_GIT_DIRTY)
    set(OSM_GIT_HASH "${OSM_GIT_HASH}-dirty")
endif()

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    OSM_MCU_BUILD
    OSM_VERSION_STR="${OSM_VERSION_STR}"
    OSM_BUILD_ID="${OSM_GIT_HASH}"
    OSM_APP_SECURE_VERSION=${OSM_APP_SECURE_VERSION}
)
if(CONFIG_OSM_DEBUG_UI)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OSM_DEBUG_UI=1)
endif()
if(CONFIG_OSM_REQUIRE_EFUSE_ROOT)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OSM_FW_USE_PROD_KEY=1)
endif()
# The shared app code targets LP64 desktop types; xtensa newlib has 32-bit long
# and 64-bit time_t, so silence format warnings on the shared sources.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error=format -Wno-error=stringop-truncation -Wno-error=stringop-overflow -Wno-error=array-bounds -Wno-format -Wno-stringop-truncation)

target_include_directories(${COMPONENT_LIB} PRIVATE
    "${OSM_SRC}"
    "${OSM_LFS}"
    "${CMAKE_CURRENT_LIST_DIR}/../../osm"
)

set_source_files_properties("${OSM_SRC}/tweetnacl.c" PROPERTIES COMPILE_FLAGS "-w")
set_source_files_properties("${OSM_LFS}/lfs.c" PROPERTIES COMPILE_FLAGS "-w -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR")
set_source_files_properties("${OSM_LFS}/lfs_util.c" PROPERTIES COMPILE_FLAGS "-w -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR")
