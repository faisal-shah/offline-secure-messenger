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
pkg_get_variable(SDL2_INCLUDE_ROOT sdl2 includedir)
target_include_directories(lvgl PUBLIC ${SDL2_INCLUDE_ROOT} ${SDL2_INCLUDE_DIRS})

# Transport backend selection
option(TRANSPORT_BLE "Use BlueZ BLE transport instead of TCP" OFF)
option(OSM_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "Build type" FORCE)
endif()

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" OSM_VERSION_STR LIMIT_COUNT 1)
string(STRIP "${OSM_VERSION_STR}" OSM_VERSION_STR)
if(NOT OSM_VERSION_STR)
    set(OSM_VERSION_STR "0.2.0")
endif()
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/../SECURITY_VERSION" OSM_APP_SECURE_VERSION LIMIT_COUNT 1)
string(STRIP "${OSM_APP_SECURE_VERSION}" OSM_APP_SECURE_VERSION)
if(NOT OSM_APP_SECURE_VERSION)
    set(OSM_APP_SECURE_VERSION "1")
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

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/littlefs
    ${SDL2_INCLUDE_ROOT}
    ${SDL2_INCLUDE_DIRS}
)

target_link_directories(${PROJECT_NAME} PRIVATE ${SDL2_LIBRARY_DIRS})
set_target_properties(${PROJECT_NAME} PROPERTIES
    BUILD_RPATH "${SDL2_LIBRARY_DIRS}"
    INSTALL_RPATH "${SDL2_LIBRARY_DIRS}")
target_link_libraries(${PROJECT_NAME} PRIVATE
    lvgl
    ${SDL2_LIBRARIES}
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
