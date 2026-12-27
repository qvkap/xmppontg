#ifndef TG_H
#define TG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "config.h"

typedef struct {
    bool is_file;
    char file_id[256];
    char filename[256];
    char content_type[128];
    char display_name[256];
    char text[4096];
    bool has_thread;
    int64_t thread_id;
    char topic_name[128];
} TgIncoming;

typedef void (*tg_message_callback)(const TgIncoming *message, void *user_data);

bool tg_send_text(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    const char *nick,
    const char *text
);

bool tg_send_url_file(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    const char *nick,
    const char *caption_body,
    const char *url
);

bool tg_download_file(
    const Config *config,
    const char *file_id,
    char *output_path,
    size_t path_size,
    size_t *output_size,
    char *output_extension,
    size_t extension_size
);

void tg_poll_loop(
    const Config *config,
    volatile int *stop_flag,
    tg_message_callback callback,
    void *user_data
);

#endif
