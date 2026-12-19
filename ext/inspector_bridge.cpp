#include "inspector_bridge.h"

#include <cstring>
#include <string_view>

#include "inspector/runtime.hpp"

namespace {

#ifdef ZTS
thread_local inspector::Runtime g_runtime;
#else
inspector::Runtime g_runtime;
#endif

inspector::Mode to_cpp_mode(uint8_t mode) noexcept {
    return (mode == INSPECTOR_MODE_DEEP) ? inspector::Mode::Deep : inspector::Mode::AlwaysOn;
}

std::string_view make_sv(const char *ptr, size_t len) noexcept {
    return (ptr != nullptr && len > 0) ? std::string_view(ptr, len) : std::string_view{};
}

}  // namespace

extern "C" {

uint8_t inspector_mode_from_str(const char *mode) {
    if (mode != nullptr && std::strcmp(mode, "deep") == 0) {
        return INSPECTOR_MODE_DEEP;
    }
    return INSPECTOR_MODE_ALWAYS_ON;
}

const char *inspector_mode_to_str(uint8_t mode) {
    return (mode == INSPECTOR_MODE_DEEP) ? "deep" : "always_on";
}

const char *inspector_event_type_to_str(uint8_t type) {
    switch (static_cast<inspector::EventType>(type)) {
        case inspector::EventType::RequestBegin:
            return "request_begin";
        case inspector::EventType::RequestEnd:
            return "request_end";
        case inspector::EventType::FuncBegin:
            return "func_begin";
        case inspector::EventType::FuncEnd:
            return "func_end";
        case inspector::EventType::Exception:
            return "exception";
        case inspector::EventType::Query:
            return "query";
        case inspector::EventType::HttpRequest:
            return "http_request";
    }
    return "unknown";
}

bool inspector_bridge_init(uint32_t buffer_capacity) {
    return g_runtime.init(buffer_capacity);
}

void inspector_bridge_shutdown(void) {
    g_runtime.shutdown();
}

void inspector_bridge_request_begin(bool enabled, uint8_t mode) {
    g_runtime.on_request_begin(enabled, to_cpp_mode(mode));
}

void inspector_bridge_request_end(const inspector_request_meta_t *meta) {
    inspector::RequestMeta cpp_meta{};
    if (meta != nullptr) {
        if (meta->method != nullptr) {
            cpp_meta.method = meta->method;
        }
        if (meta->uri != nullptr) {
            cpp_meta.uri = meta->uri;
        }
        if (meta->trace_dir != nullptr) {
            cpp_meta.trace_dir = meta->trace_dir;
        }
        cpp_meta.peak_memory_bytes = meta->peak_memory_bytes;
    }
    g_runtime.on_request_end(cpp_meta);
}

bool inspector_bridge_is_active(void) {
    return g_runtime.is_request_active();
}

uint32_t inspector_bridge_lookup_symbol(uintptr_t func_ptr) {
    return g_runtime.lookup_symbol(func_ptr);
}

uint32_t inspector_bridge_intern_symbol(uintptr_t func_ptr,
                                        const char *class_name,
                                        size_t class_len,
                                        const char *func_name,
                                        size_t func_len,
                                        const char *filename,
                                        size_t filename_len,
                                        uint32_t line,
                                        uint8_t flags) {
    return g_runtime.intern_symbol(func_ptr,
                                   make_sv(class_name, class_len),
                                   make_sv(func_name, func_len),
                                   make_sv(filename, filename_len),
                                   line,
                                   flags);
}

void inspector_bridge_func_begin(uint32_t symbol_id, uint8_t flags) {
    g_runtime.on_func_begin(symbol_id, flags);
}

void inspector_bridge_func_end(uint8_t extra_flags) {
    g_runtime.on_func_end(extra_flags);
}

void inspector_bridge_get_stats(inspector_stats_t *out) {
    if (out == nullptr) {
        return;
    }

    const inspector::RuntimeStats stats = g_runtime.stats();
    out->request_count = stats.request_count;
    out->last_request_duration_ns = stats.last_request_duration_ns;
    out->event_count = stats.event_count;
    out->dropped_count = stats.dropped_count;
    out->symbol_count = stats.symbol_count;
    out->buffer_capacity = stats.buffer_capacity;
    out->event_size = stats.event_size;
    out->active = stats.active;
    out->mode = (stats.mode == inspector::Mode::Deep) ? INSPECTOR_MODE_DEEP
                                                      : INSPECTOR_MODE_ALWAYS_ON;
}

size_t inspector_bridge_event_count(void) {
    return g_runtime.buffer().size();
}

bool inspector_bridge_get_event(size_t index, inspector_event_view_t *out) {
    if (out == nullptr) {
        return false;
    }

    const auto events = g_runtime.buffer().view();
    if (index >= events.size()) {
        return false;
    }

    const inspector::Event &ev = events[index];
    out->timestamp_ns = ev.timestamp_ns;
    out->symbol_id = ev.symbol_id;
    out->depth = ev.depth;
    out->type = static_cast<uint8_t>(ev.type);
    out->flags = ev.flags;

    if (const inspector::Symbol *sym = g_runtime.symbols().get(ev.symbol_id); sym != nullptr) {
        out->name = sym->name.c_str();
        out->filename = sym->filename.c_str();
        out->line = sym->line;
    } else {
        out->name = "";
        out->filename = "";
        out->line = 0;
    }

    return true;
}

}  // extern "C"
