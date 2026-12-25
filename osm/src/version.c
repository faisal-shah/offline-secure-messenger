#include "version.h"

#ifndef OSM_VERSION_STR
#define OSM_VERSION_STR "0.6.0"
#endif
#ifndef OSM_BUILD_ID
#define OSM_BUILD_ID "dev"
#endif

#ifndef OSM_BUILD_DATE
#define OSM_BUILD_DATE __DATE__ " " __TIME__
#endif

const char *osm_get_version(void) { return OSM_VERSION_STR; }
const char *osm_get_build_id(void) { return OSM_BUILD_ID; }
const char *osm_get_build_date(void) { return OSM_BUILD_DATE; }
