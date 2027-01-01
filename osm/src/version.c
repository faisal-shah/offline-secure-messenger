#include "version.h"

#ifndef OSM_VERSION_STR
#error "OSM_VERSION_STR must be defined by the build"
#endif
/* The simulator and firmware builds generate osm_build_id.h on every build so
 * the reported identity tracks HEAD and the dirty flag without a full
 * reconfigure/rebuild. Keep the macro fallback for standalone compiles. */
#if defined(OSM_BUILD_ID)
#define OSM_BUILD_ID_STRING OSM_BUILD_ID
#elif defined(__has_include)
#if __has_include("osm_build_id.h")
#include "osm_build_id.h"
#define OSM_BUILD_ID_STRING OSM_GENERATED_BUILD_ID
#else
#define OSM_BUILD_ID_STRING "dev"
#endif
#else
#define OSM_BUILD_ID_STRING "dev"
#endif

#ifndef OSM_BUILD_DATE
#define OSM_BUILD_DATE __DATE__ " " __TIME__
#endif

const char *osm_get_version(void) { return OSM_VERSION_STR; }
const char *osm_get_build_id(void) { return OSM_BUILD_ID_STRING; }
const char *osm_get_build_date(void) { return OSM_BUILD_DATE; }
