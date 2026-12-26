#ifndef OSM_ATTRIBUTES_H
#define OSM_ATTRIBUTES_H

/* Persistence/commit APIs return false when durable state may not match RAM.
 * Callers must handle the result; explicit (void) is reserved for test-only
 * cleanup paths or diagnostics where failure is already logged by the store. */
#if defined(__GNUC__) || defined(__clang__)
#define OSM_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
#else
#define OSM_WARN_UNUSED_RESULT
#endif

#endif /* OSM_ATTRIBUTES_H */
