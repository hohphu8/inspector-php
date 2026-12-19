#ifndef INSPECTOR_BRIDGE_H
#define INSPECTOR_BRIDGE_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    INSPECTOR_MODE_ALWAYS_ON = 0,
    INSPECTOR_MODE_DEEP = 1,
};

typedef struct inspector_stats_t {
    uint64_t request_count;
    uint64_t last_request_duration_ns;
    uint64_t event_count;
    uint64_t dropped_count;
    uint32_t buffer_capacity;
    uint32_t event_size;
    bool active;
    uint8_t mode;
} inspector_stats_t;

uint8_t inspector_mode_from_str(const char *mode);
const char *inspector_mode_to_str(uint8_t mode);

bool inspector_bridge_init(uint32_t buffer_capacity);
void inspector_bridge_shutdown(void);
void inspector_bridge_request_begin(bool enabled, uint8_t mode);
void inspector_bridge_request_end(void);
void inspector_bridge_get_stats(inspector_stats_t *out);

#ifdef __cplusplus
}
#endif

#endif /* INSPECTOR_BRIDGE_H */
