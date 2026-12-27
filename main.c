#define _POSIX_C_SOURCE 200809L
#include <curl/curl.h>
#include <ctype.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "tg.h"
#include "xmpp.h"

static volatile int global_stop_requested = 0;

static void handle_signal(int signal_number) {
    (void)signal_number;
    global_stop_requested = 1;
}

typedef struct {
    Config config;
    XmppClient *xmpp_client;
} BridgeApp;

static bool ends_with_ignore_case(const char *text, const char *suffix) {
    size_t text_length = strlen(text);
    size_t suffix_length = strlen(suffix);
    if (text_length < suffix_length) {
        return false;
    }
    for (size_t char_index = 0; char_index < suffix_length; char_index++) {
        unsigned char text_char = (unsigned char)text[text_length - suffix_length + char_index];
        unsigned char suffix_char = (unsigned char)suffix[char_index];
        if (tolower(text_char) != tolower(suffix_char)) {
            return false;
        }
    }
    return true;
}

static bool url_looks_like_file(const char *url) {
    static const char *FILE_EXTENSIONS[] = {
        ".jpg", ".jpeg", ".jpe", ".jfif", ".png", ".webp", ".gif",
        ".bmp", ".tif", ".tiff", ".heic", ".heif", ".avif", ".jxl", ".svg",
        ".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v",
        ".mp3", ".m4a", ".flac", ".wav", ".aac", ".ogg", ".opus",
        ".pdf", ".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz",
        ".txt", ".md", ".csv", ".json", ".xml", ".log",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".apk", ".deb", ".rpm",
        NULL
    };
    const char *query_start = strchr(url, '?');
    char clean_url[2048];
    size_t clean_length = query_start ? (size_t)(query_start - url) : strlen(url);
    if (clean_length >= sizeof(clean_url)) {
        clean_length = sizeof(clean_url) - 1;
    }
    memcpy(clean_url, url, clean_length);
    clean_url[clean_length] = '\0';
    for (int ext_index = 0; FILE_EXTENSIONS[ext_index]; ext_index++) {
        if (ends_with_ignore_case(clean_url, FILE_EXTENSIONS[ext_index])) {
            return true;
        }
    }
    return false;
}

static bool find_file_url(const char *text, char *output_url, size_t output_size) {
    const char *cursor = text;
    while (cursor && *cursor) {
        const char *https_pos = strstr(cursor, "https://");
        const char *http_pos = strstr(cursor, "http://");
        const char *url_start = https_pos;
        if (!url_start || (http_pos && http_pos < url_start)) {
            url_start = http_pos;
        }
        if (!url_start) {
            break;
        }
        const char *url_end = url_start;
        while (*url_end && !isspace((unsigned char)*url_end)) {
            url_end++;
        }
        size_t url_length = (size_t)(url_end - url_start);
        while (url_length > 0 && strchr(").,;\"'", url_start[url_length - 1])) {
            url_length--;
        }
        if (url_length < output_size) {
            memcpy(output_url, url_start, url_length);
            output_url[url_length] = '\0';
            if (url_looks_like_file(output_url)) {
                return true;
            }
        }
        cursor = url_end;
    }
    return false;
}

static void on_xmpp_groupchat_message(
    const char *room_jid,
    const char *nick,
    const char *body,
    const char *oob_url,
    void *user_data
) {
    BridgeApp *app = (BridgeApp *)user_data;
    bool has_thread = false;
    int64_t thread_id = 0;
    char routed_text[8192];

    const char *source_text = (body && body[0] != '\0') ? body : (oob_url ? oob_url : "");
    router_resolve_tg(&app->config, room_jid, source_text, &has_thread, &thread_id,
                      routed_text, sizeof(routed_text));

    fprintf(stderr, "xmpp -> tg %s -> %s %s: %.120s\n",
            room_jid, has_thread ? "topic" : "general", nick, source_text);

    char file_url[2048] = {0};
    if (oob_url && (strncmp(oob_url, "http://", 7) == 0 || strncmp(oob_url, "https://", 8) == 0)) {
        snprintf(file_url, sizeof(file_url), "%s", oob_url);
    } else {
        find_file_url(routed_text, file_url, sizeof(file_url));
    }

    if (file_url[0] != '\0') {
        char caption_buffer[4096];
        const char *url_position = strstr(routed_text, file_url);
        if (url_position) {
            size_t prefix_length = (size_t)(url_position - routed_text);
            size_t url_length = strlen(file_url);
            snprintf(caption_buffer, sizeof(caption_buffer), "%.*s%s",
                     (int)prefix_length, routed_text, url_position + url_length);
        } else {
            snprintf(caption_buffer, sizeof(caption_buffer), "%s",
                     (body && body[0] != '\0') ? routed_text : "");
        }
        char *caption_start = caption_buffer;
        while (*caption_start && isspace((unsigned char)*caption_start)) {
            caption_start++;
        }
        size_t caption_length = strlen(caption_start);
        while (caption_length > 0 && isspace((unsigned char)caption_start[caption_length - 1])) {
            caption_start[--caption_length] = '\0';
        }

        if (tg_send_url_file(&app->config, has_thread, thread_id, nick, caption_start, file_url)) {
            return;
        }
    }

    tg_send_text(&app->config, has_thread, thread_id, nick, routed_text);
}

static void on_telegram_incoming(const TgIncoming *message, void *user_data) {
    BridgeApp *app = (BridgeApp *)user_data;
    char target_room[256];
    char topic_tag[64];
    if (!router_resolve_xmpp(&app->config, message->has_thread, message->thread_id,
                             target_room, sizeof(target_room), topic_tag, sizeof(topic_tag))) {
        return;
    }

    char tag_prefix[160] = {0};
    if (message->has_thread) {
        if (topic_tag[0] != '\0') {
            snprintf(tag_prefix, sizeof(tag_prefix), "%s ", topic_tag);
        } else if (message->topic_name[0] != '\0') {
            snprintf(tag_prefix, sizeof(tag_prefix), "#%s ", message->topic_name);
        } else {
            snprintf(tag_prefix, sizeof(tag_prefix), "#topic_%lld ", (long long)message->thread_id);
        }
    }

    if (message->is_file) {
        char temp_path[256] = {0};
        char file_extension[32] = {0};
        size_t file_size = 0;
        if (tg_download_file(&app->config, message->file_id, temp_path, sizeof(temp_path),
                             &file_size, file_extension, sizeof(file_extension))) {
            char uploaded_url[2048] = {0};
            if (xmpp_upload_file(app->xmpp_client, temp_path, message->filename, file_size,
                                 message->content_type, uploaded_url, sizeof(uploaded_url))) {
                char header_text[4500];
                if (message->text[0] != '\0') {
                    snprintf(header_text, sizeof(header_text), "%s%s: %s",
                             tag_prefix, message->display_name, message->text);
                } else {
                    snprintf(header_text, sizeof(header_text), "%s%s:",
                             tag_prefix, message->display_name);
                }
                xmpp_send_muc(app->xmpp_client, target_room, header_text, NULL);
                xmpp_send_muc(app->xmpp_client, target_room, uploaded_url, uploaded_url);
                fprintf(stderr, "tg -> xmpp %s file %s (%zu bytes)\n",
                        target_room, message->filename, file_size);
                unlink(temp_path);
                return;
            }
            unlink(temp_path);
        }

        char fallback_text[4600];
        if (message->text[0] != '\0') {
            snprintf(fallback_text, sizeof(fallback_text), "%s%s: [file: %s] %s",
                     tag_prefix, message->display_name, message->filename, message->text);
        } else {
            snprintf(fallback_text, sizeof(fallback_text), "%s%s: [file: %s]",
                     tag_prefix, message->display_name, message->filename);
        }
        xmpp_send_muc(app->xmpp_client, target_room, fallback_text, NULL);
        return;
    }

    char outgoing_text[4600];
    snprintf(outgoing_text, sizeof(outgoing_text), "%s%s: %s",
             tag_prefix, message->display_name, message->text);
    xmpp_send_muc(app->xmpp_client, target_room, outgoing_text, NULL);
    fprintf(stderr, "tg -> xmpp %s %.120s\n", target_room, outgoing_text);
}

static void *telegram_polling_thread(void *argument) {
    BridgeApp *app = (BridgeApp *)argument;
    tg_poll_loop(&app->config, &global_stop_requested, on_telegram_incoming, app);
    return NULL;
}

int main(int argument_count, char **argument_values) {
    const char *config_path = (argument_count > 1) ? argument_values[1] : ".config";

    curl_global_init(CURL_GLOBAL_ALL);
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGPIPE, SIG_IGN);

    BridgeApp app;
    memset(&app, 0, sizeof(app));
    if (config_load(&app.config, config_path) != 0) {
        curl_global_cleanup();
        return 1;
    }

    fprintf(stderr, "bridge start xmpp <-> TG (%s)\n", config_path);
    fprintf(stderr, "bridge TG chat: %lld | xmpp room: %s\n",
            (long long)app.config.tg_chat_id, app.config.xmpp_muc_room);

    app.xmpp_client = xmpp_create(&app.config, on_xmpp_groupchat_message, &app);
    if (!app.xmpp_client) {
        curl_global_cleanup();
        return 1;
    }

    pthread_t telegram_thread_id;
    if (pthread_create(&telegram_thread_id, NULL, telegram_polling_thread, &app) != 0) {
        fprintf(stderr, "bridge failed to start telegram polling thread\n");
        xmpp_destroy(app.xmpp_client);
        curl_global_cleanup();
        return 1;
    }

    xmpp_run_loop(app.xmpp_client, &global_stop_requested);
    pthread_join(telegram_thread_id, NULL);

    xmpp_destroy(app.xmpp_client);
    curl_global_cleanup();
    fprintf(stderr, "bridge stopped\n");
    return 0;
}
