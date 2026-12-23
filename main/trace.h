#pragma once
// Raw packet dumps, switched at runtime with the console command "trace".
#include "esp_log.h"
#include "esp_log_buffer.h"
#include <stdbool.h>

extern volatile bool trace_enabled;

#define TRACE_PACKET(tag, label, data, len)                                    \
  do {                                                                         \
    if (trace_enabled) {                                                       \
      ESP_LOGI(tag, "%s (%u bytes)", label, (unsigned)(len));                  \
      ESP_LOG_BUFFER_HEX(tag, data, len);                                      \
    }                                                                          \
  } while (0)
