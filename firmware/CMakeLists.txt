cmake_minimum_required(VERSION 3.16)

file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/../VERSION" OSM_VERSION_STR LIMIT_COUNT 1)
string(STRIP "${OSM_VERSION_STR}" OSM_VERSION_STR)
if(NOT OSM_VERSION_STR)
    message(FATAL_ERROR "VERSION file is missing or empty")
endif()
set(PROJECT_VER "${OSM_VERSION_STR}")
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/components")
# Allow production/board overlay defaults via -DSDKCONFIG_DEFAULTS="...".
if(NOT SDKCONFIG_DEFAULTS)
    set(SDKCONFIG_DEFAULTS "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(osm_firmware)
