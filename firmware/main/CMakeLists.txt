cmake_minimum_required(VERSION 3.16)

set(OSM_SRC "${CMAKE_CURRENT_LIST_DIR}/../../osm/src")
set(OSM_LFS "${CMAKE_CURRENT_LIST_DIR}/../../osm/littlefs")

set(OSM_APP_SOURCES
    "${OSM_SRC}/app.c"
    "${OSM_SRC}/peer.c"
    "${OSM_SRC}/crypto.c"
    "${OSM_SRC}/tweetnacl.c"
    "${OSM_SRC}/data/contacts.c"
    "${OSM_SRC}/data/identity.c"
    "${OSM_SRC}/data/device.c"
    "${OSM_SRC}/data/messages.c"
    "${OSM_SRC}/data/locked_inbox.c"
    "${OSM_SRC}/data/passwords.c"
    "${OSM_SRC}/text_util.c"
    "${OSM_SRC}/data/totp_store.c"
    "${OSM_SRC}/json_stream.c"
    "${OSM_SRC}/json_flat.c"
    "${OSM_SRC}/totp.c"
    "${OSM_SRC}/security/lock.c"
    "${OSM_SRC}/security/secure_storage.c"
    "${OSM_SRC}/security/proto_crypto.c"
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
    "${OSM_SRC}/screens/scr_passwords.c"
    "${OSM_SRC}/screens/scr_pm_entry.c"
    "${OSM_SRC}/screens/scr_totp.c"
    "${OSM_SRC}/screens/scr_totp_entry.c"
    "${OSM_SRC}/screens/scr_home.c"
    "${OSM_SRC}/screens/scr_nearby.c"
    "${OSM_SRC}/screens/scr_fido.c"
    "${OSM_SRC}/screens/scr_lock.c"
    "${OSM_SRC}/screens/scr_update.c"
    "${OSM_SRC}/screens/scr_safe.c"
    "${OSM_SRC}/screens/ui_common.c"
    "${OSM_SRC}/fw_update.c"
    "${OSM_SRC}/fido/fido.c"
    "${OSM_SRC}/fido/fido_cbor.c"
    "${OSM_SRC}/fido/fido_crypto.c"
    "${OSM_SRC}/fido/fido_x509.c"
    "${OSM_SRC}/fido/fido_store.c"
    "${OSM_SRC}/fido/fido_pin.c"
    "${OSM_SRC}/fido/fido_hid.c"
    "${OSM_SRC}/fido/fido_ble.c"
    "${OSM_SRC}/screens/scr_fido_prompt.c"
    "${OSM_SRC}/transport/transport_common.c"
    "${OSM_SRC}/transport/ble_session.c"
    "${OSM_SRC}/hal/hal_time_util.c"
    "${OSM_SRC}/version.c"
)

set(OSM_QEMU_SRCS "")
set(OSM_BLE_SRCS "")
if(CONFIG_OSM_QEMU_TEST)
    list(APPEND OSM_APP_SOURCES "transport_qemu.c")
    list(APPEND OSM_QEMU_SRCS "qemu_test.c")
else()
    list(APPEND OSM_APP_SOURCES "${OSM_SRC}/transport/transport_ble_nimble.c")
    list(APPEND OSM_BLE_SRCS "ble_services.c" "peer_ble_nimble.c")
endif()
if(CONFIG_OSM_DEBUG_UI)
    list(APPEND OSM_QEMU_SRCS "debug_ui.c" "debug_ui_resp.c" "low_power.c"
         "lp_stats.c")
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
         "hal_boot_guard_esp.c"
         "hal_coop_esp.c"
         "hal_hid_esp.c"
         "usb_mode.c"
         "usb_composite.c"
         "fido_transport_esp.c"
         ${OSM_BLE_SRCS}
         ${OSM_QEMU_SRCS}
         ${OSM_APP_SOURCES}
         "${OSM_LFS}/lfs.c"
         "${OSM_LFS}/lfs_util.c"
    INCLUDE_DIRS "."
    REQUIRES osm_board lvgl bt nvs_flash esp_partition esp_timer esp_system heap esp_app_format bootloader_support sdmmc fatfs esp_driver_sdmmc esp_adc esp_pm esp_driver_usb_serial_jtag mbedtls
    PRIV_REQUIRES esp_hw_support esp_common app_update efuse spi_flash
)

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_LIST_DIR}/../../VERSION"
    "${CMAKE_CURRENT_LIST_DIR}/../../SECURITY_VERSION")
file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/../../VERSION" OSM_VERSION_STR LIMIT_COUNT 1)
string(STRIP "${OSM_VERSION_STR}" OSM_VERSION_STR)
if(NOT OSM_VERSION_STR)
    message(FATAL_ERROR "VERSION file is missing or empty")
endif()
file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/../../SECURITY_VERSION" OSM_APP_SECURE_VERSION LIMIT_COUNT 1)
string(STRIP "${OSM_APP_SECURE_VERSION}" OSM_APP_SECURE_VERSION)
if(NOT OSM_APP_SECURE_VERSION)
    message(FATAL_ERROR "SECURITY_VERSION file is missing or empty")
endif()
if(NOT OSM_APP_SECURE_VERSION MATCHES "^[0-9]+$")
    message(FATAL_ERROR "SECURITY_VERSION must contain a positive integer")
endif()
if(OSM_APP_SECURE_VERSION LESS 1)
    message(FATAL_ERROR "SECURITY_VERSION must be >= 1")
endif()

# Build identity (git short hash + dirty marker) is generated into
# osm_build_id.h on every build so HEAD/dirty changes show up without a stale
# CMake configure cache or a full rebuild.
set(OSM_BUILD_ID_HEADER "${CMAKE_CURRENT_BINARY_DIR}/osm_build_id.h")
add_custom_target(osm_fw_build_id ALL
    COMMAND "${CMAKE_COMMAND}"
        "-DSOURCE_DIR=${CMAKE_CURRENT_LIST_DIR}/../.."
        "-DOUTPUT=${OSM_BUILD_ID_HEADER}"
        -P "${CMAKE_CURRENT_LIST_DIR}/../../tools/ci/write_build_id.cmake"
    COMMENT "Checking build identity")
add_dependencies(${COMPONENT_LIB} osm_fw_build_id)

# Optional self-owned update trust table: a file of "label=<64-hex>" lines.
set(OSM_FW_UPDATE_KEYS_FILE "" CACHE FILEPATH
    "Optional custom Ed25519 firmware-update public key table (label=64-hex lines)")
if(OSM_FW_UPDATE_KEYS_FILE)
    get_filename_component(_osm_update_keys_abs "${OSM_FW_UPDATE_KEYS_FILE}"
                           ABSOLUTE BASE_DIR "${CMAKE_CURRENT_LIST_DIR}/../..")
    if(NOT EXISTS "${_osm_update_keys_abs}")
        message(FATAL_ERROR "OSM_FW_UPDATE_KEYS_FILE not found: ${_osm_update_keys_abs}")
    endif()
    find_program(_OSM_UPDATE_KEYS_PYTHON NAMES python3 python)
    if(NOT _OSM_UPDATE_KEYS_PYTHON)
        message(FATAL_ERROR "python3 is required to generate the custom update key table")
    endif()
    set(_osm_update_keys_header
        "${CMAKE_CURRENT_BINARY_DIR}/osm_fw_update_keys_generated.h")
    execute_process(
        COMMAND "${_OSM_UPDATE_KEYS_PYTHON}"
                "${CMAKE_CURRENT_LIST_DIR}/../../tools/ci/gen_update_keys.py"
                --input "${_osm_update_keys_abs}"
                --output "${_osm_update_keys_header}"
        RESULT_VARIABLE _osm_update_keys_rc
        OUTPUT_VARIABLE _osm_update_keys_out
        ERROR_VARIABLE _osm_update_keys_err)
    if(NOT _osm_update_keys_rc EQUAL 0)
        message(FATAL_ERROR "Invalid OSM_FW_UPDATE_KEYS_FILE: ${_osm_update_keys_err}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
        "${_osm_update_keys_abs}"
        "${CMAKE_CURRENT_LIST_DIR}/../../tools/ci/gen_update_keys.py")
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OSM_FW_UPDATE_KEYS_CUSTOM=1)
endif()

if(CONFIG_APP_REPRODUCIBLE_BUILD)
    set(_osm_had_sde FALSE)
    if(DEFINED ENV{SOURCE_DATE_EPOCH})
        set(_osm_had_sde TRUE)
        set(_osm_prev_sde "$ENV{SOURCE_DATE_EPOCH}")
    endif()
    if(DEFINED ENV{SOURCE_DATE_EPOCH} AND NOT "$ENV{SOURCE_DATE_EPOCH}" STREQUAL "")
        set(OSM_BUILD_EPOCH "$ENV{SOURCE_DATE_EPOCH}")
    else()
        execute_process(
            COMMAND git log -1 --format=%ct
            WORKING_DIRECTORY "${CMAKE_CURRENT_LIST_DIR}/../.."
            OUTPUT_VARIABLE OSM_BUILD_EPOCH
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
    if(NOT OSM_BUILD_EPOCH)
        set(OSM_BUILD_DATE "reproducible")
    else()
        set(ENV{SOURCE_DATE_EPOCH} "${OSM_BUILD_EPOCH}")
        string(TIMESTAMP OSM_BUILD_DATE "%b %d %Y %H:%M:%S" UTC)
        if(_osm_had_sde)
            set(ENV{SOURCE_DATE_EPOCH} "${_osm_prev_sde}")
        else()
            unset(ENV{SOURCE_DATE_EPOCH})
        endif()
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        OSM_BUILD_DATE="${OSM_BUILD_DATE}")
endif()

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    OSM_MCU_BUILD
    OSM_VERSION_STR="${OSM_VERSION_STR}"
    OSM_APP_SECURE_VERSION=${OSM_APP_SECURE_VERSION}
)
if(CONFIG_OSM_DEBUG_UI)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OSM_DEBUG_UI=1)
endif()
if("${OSM_BUILD_PROFILE}" STREQUAL "prod"
   OR CONFIG_OSM_REQUIRE_EFUSE_ROOT
   OR CONFIG_SECURE_BOOT
   OR CONFIG_SECURE_FLASH_ENC_ENABLED
   OR CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK)
    if(("${OSM_BUILD_PROFILE}" STREQUAL "prod"
        OR CONFIG_SECURE_BOOT
        OR CONFIG_SECURE_FLASH_ENC_ENABLED
        OR CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK)
       AND NOT CONFIG_OSM_REQUIRE_EFUSE_ROOT)
        message(FATAL_ERROR
            "Production/hardened build requires CONFIG_OSM_REQUIRE_EFUSE_ROOT=y; "
            "use --prod and sdkconfig.production.defaults")
    endif()
    if(CONFIG_OSM_DEBUG_UI)
        message(FATAL_ERROR
            "Production/hardened build must not enable CONFIG_OSM_DEBUG_UI "
            "(check sdkconfig.production.defaults)")
    endif()
    foreach(_osm_req
            CONFIG_SECURE_BOOT
            CONFIG_SECURE_BOOT_V2_ENABLED
            CONFIG_SECURE_FLASH_ENC_ENABLED
            CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE
            CONFIG_SECURE_DISABLE_ROM_DL_MODE
            CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK
            CONFIG_APP_REPRODUCIBLE_BUILD
            CONFIG_ESP_CONSOLE_NONE
            CONFIG_ESP_CONSOLE_SECONDARY_NONE
            CONFIG_LOG_DEFAULT_LEVEL_NONE
            CONFIG_COMPILER_STACK_CHECK)
        set(_osm_val "${${_osm_req}}")
        if(NOT _osm_val)
            message(FATAL_ERROR
                "Production build requires ${_osm_req}=y "
                "(check sdkconfig.production.defaults)")
        endif()
    endforeach()
    if(NOT "${CONFIG_BOOTLOADER_APP_SECURE_VERSION}" STREQUAL "${OSM_APP_SECURE_VERSION}")
        message(FATAL_ERROR
            "Production build CONFIG_BOOTLOADER_APP_SECURE_VERSION="
            "'${CONFIG_BOOTLOADER_APP_SECURE_VERSION}' does not match "
            "SECURITY_VERSION='${OSM_APP_SECURE_VERSION}'")
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OSM_FW_USE_PROD_KEY=1)
endif()
# The shared app code targets LP64 desktop types; xtensa newlib has 32-bit long
# and 64-bit time_t, so silence format warnings on the shared sources.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error=format -Wno-error=stringop-truncation -Wno-error=stringop-overflow -Wno-error=array-bounds -Wno-format -Wno-stringop-truncation)

target_include_directories(${COMPONENT_LIB} PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${OSM_SRC}"
    "${OSM_LFS}"
    "${CMAKE_CURRENT_LIST_DIR}/../../osm"
)

set_source_files_properties("${OSM_SRC}/tweetnacl.c" PROPERTIES COMPILE_FLAGS "-w")
set_source_files_properties("${OSM_LFS}/lfs.c" PROPERTIES COMPILE_FLAGS "-w -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR")
set_source_files_properties("${OSM_LFS}/lfs_util.c" PROPERTIES COMPILE_FLAGS "-w -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR")
