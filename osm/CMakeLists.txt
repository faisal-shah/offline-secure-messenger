cmake_minimum_required(VERSION 3.16)
project(secure_communicator C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# LVGL configuration
set(LV_CONF_PATH "${CMAKE_CURRENT_SOURCE_DIR}/lv_conf.h" CACHE STRING "" FORCE)
add_subdirectory(lvgl)

# SDL2
find_package(PkgConfig REQUIRED)
pkg_check_modules(SDL2 REQUIRED sdl2)
# P-256/ECDSA for the FIDO2/U2F prototype (host libmbedcrypto; firmware uses IDF mbedtls)
pkg_check_modules(MBEDCRYPTO REQUIRED mbedcrypto)
pkg_get_variable(SDL2_INCLUDE_ROOT sdl2 includedir)
target_include_directories(lvgl PUBLIC ${SDL2_INCLUDE_ROOT} ${SDL2_INCLUDE_DIRS})

# Transport backend selection
option(TRANSPORT_BLE "Use BlueZ BLE transport instead of TCP" OFF)
option(OSM_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "Build type" FORCE)
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION"
    "${CMAKE_CURRENT_SOURCE_DIR}/../SECURITY_VERSION")
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" OSM_VERSION_STR LIMIT_COUNT 1)
string(STRIP "${OSM_VERSION_STR}" OSM_VERSION_STR)
if(NOT OSM_VERSION_STR)
    message(FATAL_ERROR "VERSION file is missing or empty")
endif()
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../SECURITY_VERSION" OSM_APP_SECURE_VERSION LIMIT_COUNT 1)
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

# Firmware/simulator build identity (git short hash + dirty marker)
execute_process(
    COMMAND git rev-parse --short HEAD
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
    OUTPUT_VARIABLE OSM_GIT_HASH
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT OSM_GIT_HASH)
    set(OSM_GIT_HASH "dev")
endif()
execute_process(
    COMMAND git status --porcelain --untracked-files=no
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/.."
    OUTPUT_VARIABLE OSM_GIT_DIRTY
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(OSM_GIT_DIRTY)
    set(OSM_GIT_HASH "${OSM_GIT_HASH}-dirty")
endif()


# LittleFS sources
set(LFS_SOURCES
    littlefs/lfs.c
    littlefs/lfs_util.c
    littlefs/bd/lfs_filebd.c
    littlefs/bd/lfs_rambd.c
)

# Main executable
file(GLOB_RECURSE APP_SOURCES
    "src/*.c"
)

if(TRANSPORT_BLE)
    list(FILTER APP_SOURCES EXCLUDE REGEX "transport_tcp\\.c$")
    list(FILTER APP_SOURCES EXCLUDE REGEX "transport_ble_nimble\\.c$")
    pkg_check_modules(DBUS REQUIRED dbus-1)
else()
    list(FILTER APP_SOURCES EXCLUDE REGEX "transport_ble_bluez\\.c$")
    list(FILTER APP_SOURCES EXCLUDE REGEX "transport_ble_nimble\\.c$")
endif()

add_executable(${PROJECT_NAME} ${APP_SOURCES} ${LFS_SOURCES})

# Optional self-owned update trust table: a file of "label=<64-hex>" lines.
set(OSM_FW_UPDATE_KEYS_FILE "" CACHE FILEPATH
    "Optional custom Ed25519 firmware-update public key table (label=64-hex lines)")
if(OSM_FW_UPDATE_KEYS_FILE)
    get_filename_component(_osm_update_keys_abs "${OSM_FW_UPDATE_KEYS_FILE}"
                           ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/..")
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
                "${CMAKE_CURRENT_SOURCE_DIR}/../tools/ci/gen_update_keys.py"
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
        "${CMAKE_CURRENT_SOURCE_DIR}/../tools/ci/gen_update_keys.py")
    target_include_directories(${PROJECT_NAME} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_compile_definitions(${PROJECT_NAME} PRIVATE OSM_FW_UPDATE_KEYS_CUSTOM=1)
endif()

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/littlefs
    ${SDL2_INCLUDE_ROOT}
    ${SDL2_INCLUDE_DIRS}
    ${MBEDCRYPTO_INCLUDE_DIRS}
)

target_link_directories(${PROJECT_NAME} PRIVATE ${SDL2_LIBRARY_DIRS} ${MBEDCRYPTO_LIBRARY_DIRS})
set_target_properties(${PROJECT_NAME} PROPERTIES
    BUILD_RPATH "${SDL2_LIBRARY_DIRS}"
    INSTALL_RPATH "${SDL2_LIBRARY_DIRS}")
target_link_libraries(${PROJECT_NAME} PRIVATE
    lvgl
    ${SDL2_LIBRARIES}
    ${MBEDCRYPTO_LIBRARIES}
    m
)

if(TRANSPORT_BLE)
    target_compile_definitions(${PROJECT_NAME} PRIVATE TRANSPORT_BLE)
    target_include_directories(${PROJECT_NAME} PRIVATE ${DBUS_INCLUDE_DIRS})
    target_link_libraries(${PROJECT_NAME} PRIVATE ${DBUS_LIBRARIES})
endif()

target_compile_definitions(${PROJECT_NAME} PRIVATE
    OSM_VERSION_STR="${OSM_VERSION_STR}"
    OSM_BUILD_ID="${OSM_GIT_HASH}"
    OSM_APP_SECURE_VERSION=${OSM_APP_SECURE_VERSION}
)
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra -Wno-unused-parameter)

if(OSM_ENABLE_SANITIZERS)
    target_compile_options(${PROJECT_NAME} PRIVATE
        -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_link_options(${PROJECT_NAME} PRIVATE
        -fsanitize=address,undefined)
endif()

if(NOT TRANSPORT_BLE)
    target_compile_definitions(${PROJECT_NAME} PRIVATE TRANSPORT_TCP)
endif()

# Suppress warnings from vendored code
set_source_files_properties(src/tweetnacl.c PROPERTIES COMPILE_FLAGS "-w")
set_source_files_properties(littlefs/lfs.c PROPERTIES COMPILE_FLAGS "-w -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR")
set_source_files_properties(littlefs/lfs_util.c PROPERTIES COMPILE_FLAGS "-w")
