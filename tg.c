#define _POSIX_C_SOURCE 200809L
#include "tg.h"

#include <ctype.h>
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <yyjson.h>

#define MAX_FILE_BYTES (50UL * 1024UL * 1024UL)

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
} MemoryBuffer;

static size_t write_memory_buffer(void *chunk, size_t item_size, size_t item_count, void *user_data) {
    size_t byte_count = item_size * item_count;
    MemoryBuffer *buffer = (MemoryBuffer *)user_data;
    if (buffer->length + byte_count + 1 > buffer->capacity) {
        size_t new_capacity = buffer->capacity ? buffer->capacity * 2 : 4096;
        while (new_capacity < buffer->length + byte_count + 1) {
            new_capacity *= 2;
        }
        if (new_capacity > 8 * 1024 * 1024) {
            return 0;
        }
        char *resized = realloc(buffer->data, new_capacity);
        if (!resized) {
            return 0;
        }
        buffer->data = resized;
        buffer->capacity = new_capacity;
    }
    memcpy(buffer->data + buffer->length, chunk, byte_count);
    buffer->length += byte_count;
    buffer->data[buffer->length] = '\0';
    return byte_count;
}

typedef struct {
    FILE *file_pointer;
    size_t bytes_written;
    size_t max_bytes;
} FileSink;

static size_t write_file_sink(void *chunk, size_t item_size, size_t item_count, void *user_data) {
    FileSink *sink = (FileSink *)user_data;
    size_t byte_count = item_size * item_count;
    if (sink->bytes_written + byte_count > sink->max_bytes) {
        return 0;
    }
    size_t written_now = fwrite(chunk, 1, byte_count, sink->file_pointer);
    sink->bytes_written += written_now;
    return written_now;
}

static size_t header_content_type_callback(char *header_line, size_t item_size, size_t item_count, void *user_data) {
    size_t header_length = item_size * item_count;
    char *content_type = (char *)user_data;
    if (header_length > 13 && strncasecmp(header_line, "Content-Type:", 13) == 0) {
        const char *cursor = header_line + 13;
        while (*cursor && isspace((unsigned char)*cursor)) {
            cursor++;
        }
        size_t char_index = 0;
        while (cursor[char_index] && cursor[char_index] != ';' &&
               cursor[char_index] != '\r' && cursor[char_index] != '\n' &&
               char_index < 127) {
            content_type[char_index] = (char)tolower((unsigned char)cursor[char_index]);
            char_index++;
        }
        while (char_index > 0 && isspace((unsigned char)content_type[char_index - 1])) {
            char_index--;
        }
        content_type[char_index] = '\0';
    }
    return header_length;
}

static void html_escape(const char *source, char *destination, size_t destination_size) {
    size_t write_index = 0;
    for (size_t read_index = 0; source[read_index] && write_index + 6 < destination_size; read_index++) {
        switch (source[read_index]) {
            case '&': memcpy(destination + write_index, "&amp;", 5); write_index += 5; break;
            case '<': memcpy(destination + write_index, "&lt;", 4); write_index += 4; break;
            case '>': memcpy(destination + write_index, "&gt;", 4); write_index += 4; break;
            case '"': memcpy(destination + write_index, "&quot;", 6); write_index += 6; break;
            default: destination[write_index++] = source[read_index]; break;
        }
    }
    destination[write_index] = '\0';
}

static void extract_url_extension(const char *url, char *output, size_t output_size) {
    output[0] = '\0';
    const char *query_start = strchr(url, '?');
    const char *path_end = query_start ? query_start : url + strlen(url);
    const char *last_slash = path_end;
    while (last_slash > url && last_slash[-1] != '/') {
        last_slash--;
    }
    const char *last_dot = path_end;
    while (last_dot > last_slash && last_dot[-1] != '.') {
        last_dot--;
    }
    if (last_dot > last_slash && (size_t)(path_end - (last_dot - 1)) < output_size) {
        size_t extension_length = (size_t)(path_end - (last_dot - 1));
        for (size_t char_index = 0; char_index < extension_length; char_index++) {
            output[char_index] = (char)tolower((unsigned char)last_dot[char_index - 1]);
        }
        output[extension_length] = '\0';
    }
}

static void extract_url_filename(const char *url, char *output, size_t output_size) {
    const char *query_start = strchr(url, '?');
    const char *path_end = query_start ? query_start : url + strlen(url);
    const char *last_slash = path_end;
    while (last_slash > url && last_slash[-1] != '/') {
        last_slash--;
    }
    size_t name_length = (size_t)(path_end - last_slash);
    if (name_length > 0 && name_length < output_size) {
        memcpy(output, last_slash, name_length);
        output[name_length] = '\0';
        return;
    }
    snprintf(output, output_size, "file.bin");
}

static bool tg_api_post_json(const Config *config, const char *method, const char *json_body, MemoryBuffer *response) {
    char api_url[512];
    snprintf(api_url, sizeof(api_url), "%s/bot%s/%s", config->tg_api_base, config->tg_bot_token, method);

    CURL *curl_handle = curl_easy_init();
    if (!curl_handle) {
        return false;
    }

    struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/json");
    curl_easy_setopt(curl_handle, CURLOPT_URL, api_url);
    curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, json_body);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, write_memory_buffer);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, response);
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, 35L);
    curl_easy_setopt(curl_handle, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl_handle, CURLOPT_NOSIGNAL, 1L);

    CURLcode curl_result = curl_easy_perform(curl_handle);
    long http_code = 0;
    curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, &http_code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl_handle);

    return curl_result == CURLE_OK && http_code >= 200 && http_code < 300;
}

bool tg_send_text(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    const char *nick,
    const char *text
) {
    char escaped_nick[512];
    char escaped_text[8192];
    html_escape(nick ? nick : "xmpp", escaped_nick, sizeof(escaped_nick));
    html_escape(text ? text : "", escaped_text, sizeof(escaped_text));

    char formatted_text[9000];
    if (nick && nick[0] != '\0') {
        snprintf(formatted_text, sizeof(formatted_text), "<b>%s</b>: %s", escaped_nick, escaped_text);
    } else {
        snprintf(formatted_text, sizeof(formatted_text), "%s", escaped_text);
    }

    yyjson_mut_doc *json_doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(json_doc);
    yyjson_mut_doc_set_root(json_doc, root);
    yyjson_mut_obj_add_sint(json_doc, root, "chat_id", config->tg_chat_id);
    if (has_thread) {
        yyjson_mut_obj_add_sint(json_doc, root, "message_thread_id", thread_id);
    }
    yyjson_mut_obj_add_str(json_doc, root, "text", formatted_text);
    yyjson_mut_obj_add_str(json_doc, root, "parse_mode", "HTML");
    yyjson_mut_obj_add_bool(json_doc, root, "disable_web_page_preview", true);

    char *json_body = yyjson_mut_write(json_doc, 0, NULL);
    yyjson_mut_doc_free(json_doc);
    if (!json_body) {
        return false;
    }

    MemoryBuffer response = {0};
    bool success = tg_api_post_json(config, "sendMessage", json_body, &response);
    if (!success) {
        fprintf(stderr, "tg sendMessage failed: %s\n", response.data ? response.data : "no response");
    }
    free(json_body);
    free(response.data);
    return success;
}

bool tg_send_url_file(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    const char *nick,
    const char *caption_body,
    const char *url
) {
    char temp_path[] = "/tmp/xmpp_tg_dl_XXXXXX";
    int temp_fd = mkstemp(temp_path);
    if (temp_fd < 0) {
        return false;
    }
    FILE *temp_file = fdopen(temp_fd, "wb");
    if (!temp_file) {
        close(temp_fd);
        unlink(temp_path);
        return false;
    }

    char content_type[128] = {0};
    FileSink sink = { .file_pointer = temp_file, .bytes_written = 0, .max_bytes = MAX_FILE_BYTES };

    CURL *download_curl = curl_easy_init();
    if (!download_curl) {
        fclose(temp_file);
        unlink(temp_path);
        return false;
    }
    curl_easy_setopt(download_curl, CURLOPT_URL, url);
    curl_easy_setopt(download_curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(download_curl, CURLOPT_WRITEFUNCTION, write_file_sink);
    curl_easy_setopt(download_curl, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(download_curl, CURLOPT_HEADERFUNCTION, header_content_type_callback);
    curl_easy_setopt(download_curl, CURLOPT_HEADERDATA, content_type);
    curl_easy_setopt(download_curl, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(download_curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(download_curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode download_result = curl_easy_perform(download_curl);
    long download_http_code = 0;
    curl_easy_getinfo(download_curl, CURLINFO_RESPONSE_CODE, &download_http_code);
    curl_easy_cleanup(download_curl);
    fclose(temp_file);

    if (download_result != CURLE_OK || download_http_code != 200 || sink.bytes_written == 0 ||
        strcmp(content_type, "text/html") == 0 || strcmp(content_type, "application/xhtml+xml") == 0) {
        unlink(temp_path);
        return false;
    }

    char filename[256];
    extract_url_filename(url, filename, sizeof(filename));

    char escaped_nick[256];
    char escaped_caption[1024];
    html_escape(nick ? nick : "xmpp", escaped_nick, sizeof(escaped_nick));
    char caption[1400];
    if (caption_body && caption_body[0] != '\0') {
        html_escape(caption_body, escaped_caption, sizeof(escaped_caption));
        snprintf(caption, sizeof(caption), "<b>%s</b>: %s", escaped_nick, escaped_caption);
    } else {
        snprintf(caption, sizeof(caption), "<b>%s</b>:", escaped_nick);
    }
    const char *caption_to_send = (strlen(caption) <= 1024) ? caption : NULL;

    char api_url[512];
    snprintf(api_url, sizeof(api_url), "%s/bot%s/sendDocument", config->tg_api_base, config->tg_bot_token);

    CURL *upload_curl = curl_easy_init();
    if (!upload_curl) {
        unlink(temp_path);
        return false;
    }

    curl_mime *mime = curl_mime_init(upload_curl);
    curl_mimepart *part;

    char chat_id_text[64];
    snprintf(chat_id_text, sizeof(chat_id_text), "%lld", (long long)config->tg_chat_id);
    part = curl_mime_addpart(mime);
    curl_mime_name(part, "chat_id");
    curl_mime_data(part, chat_id_text, CURL_ZERO_TERMINATED);

    if (has_thread) {
        char thread_id_text[64];
        snprintf(thread_id_text, sizeof(thread_id_text), "%lld", (long long)thread_id);
        part = curl_mime_addpart(mime);
        curl_mime_name(part, "message_thread_id");
        curl_mime_data(part, thread_id_text, CURL_ZERO_TERMINATED);
    }

    if (caption_to_send) {
        part = curl_mime_addpart(mime);
        curl_mime_name(part, "caption");
        curl_mime_data(part, caption_to_send, CURL_ZERO_TERMINATED);

        part = curl_mime_addpart(mime);
        curl_mime_name(part, "parse_mode");
        curl_mime_data(part, "HTML", CURL_ZERO_TERMINATED);
    }

    part = curl_mime_addpart(mime);
    curl_mime_name(part, "document");
    curl_mime_filedata(part, temp_path);
    curl_mime_filename(part, filename);

    MemoryBuffer response = {0};
    curl_easy_setopt(upload_curl, CURLOPT_URL, api_url);
    curl_easy_setopt(upload_curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(upload_curl, CURLOPT_WRITEFUNCTION, write_memory_buffer);
    curl_easy_setopt(upload_curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(upload_curl, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(upload_curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(upload_curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode upload_result = curl_easy_perform(upload_curl);
    long upload_http_code = 0;
    curl_easy_getinfo(upload_curl, CURLINFO_RESPONSE_CODE, &upload_http_code);
    curl_mime_free(mime);
    curl_easy_cleanup(upload_curl);
    unlink(temp_path);

    bool success = (upload_result == CURLE_OK && upload_http_code >= 200 && upload_http_code < 300);
    if (!success) {
        fprintf(stderr, "tg sendDocument failed (http %ld): %s\n",
                upload_http_code, response.data ? response.data : "");
    }
    free(response.data);

    if (success && !caption_to_send && caption_body && caption_body[0] != '\0') {
        tg_send_text(config, has_thread, thread_id, nick, caption_body);
    }
    return success;
}

bool tg_download_file(
    const Config *config,
    const char *file_id,
    char *output_path,
    size_t path_size,
    size_t *output_size,
    char *output_extension,
    size_t extension_size
) {
    char request_body[512];
    snprintf(request_body, sizeof(request_body), "{\"file_id\":\"%s\"}", file_id);
    MemoryBuffer response = {0};
    if (!tg_api_post_json(config, "getFile", request_body, &response) || !response.data) {
        free(response.data);
        return false;
    }

    yyjson_doc *json_doc = yyjson_read(response.data, response.length, 0);
    free(response.data);
    if (!json_doc) {
        return false;
    }

    yyjson_val *root = yyjson_doc_get_root(json_doc);
    yyjson_val *result_obj = yyjson_obj_get(root, "result");
    yyjson_val *file_path_val = result_obj ? yyjson_obj_get(result_obj, "file_path") : NULL;
    if (!file_path_val || !yyjson_is_str(file_path_val)) {
        yyjson_doc_free(json_doc);
        return false;
    }

    const char *remote_file_path = yyjson_get_str(file_path_val);
    if (output_extension && extension_size > 0) {
        extract_url_extension(remote_file_path, output_extension, extension_size);
    }

    char temp_path[] = "/tmp/xmpp_tg_up_XXXXXX";
    int temp_fd = mkstemp(temp_path);
    if (temp_fd < 0) {
        yyjson_doc_free(json_doc);
        return false;
    }
    FILE *temp_file = fdopen(temp_fd, "wb");
    if (!temp_file) {
        close(temp_fd);
        unlink(temp_path);
        yyjson_doc_free(json_doc);
        return false;
    }

    if (remote_file_path[0] == '/') {
        FILE *local_source = fopen(remote_file_path, "rb");
        yyjson_doc_free(json_doc);
        if (!local_source) {
            fclose(temp_file);
            unlink(temp_path);
            return false;
        }
        size_t copied_bytes = 0;
        char copy_buffer[65536];
        size_t read_bytes;
        while ((read_bytes = fread(copy_buffer, 1, sizeof(copy_buffer), local_source)) > 0) {
            if (copied_bytes + read_bytes > MAX_FILE_BYTES ||
                fwrite(copy_buffer, 1, read_bytes, temp_file) != read_bytes) {
                fclose(local_source);
                fclose(temp_file);
                unlink(temp_path);
                return false;
            }
            copied_bytes += read_bytes;
        }
        fclose(local_source);
        fclose(temp_file);
        if (copied_bytes == 0) {
            unlink(temp_path);
            return false;
        }
        snprintf(output_path, path_size, "%s", temp_path);
        if (output_size) {
            *output_size = copied_bytes;
        }
        return true;
    }

    char download_url[1024];
    snprintf(download_url, sizeof(download_url),
             "%s/file/bot%s/%s", config->tg_api_base, config->tg_bot_token, remote_file_path);
    yyjson_doc_free(json_doc);

    FileSink sink = { .file_pointer = temp_file, .bytes_written = 0, .max_bytes = MAX_FILE_BYTES };
    CURL *curl_handle = curl_easy_init();
    if (!curl_handle) {
        fclose(temp_file);
        unlink(temp_path);
        return false;
    }
    curl_easy_setopt(curl_handle, CURLOPT_URL, download_url);
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, write_file_sink);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, &sink);
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(curl_handle, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl_handle, CURLOPT_NOSIGNAL, 1L);

    CURLcode curl_result = curl_easy_perform(curl_handle);
    long http_code = 0;
    curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, &http_code);
    curl_easy_cleanup(curl_handle);
    fclose(temp_file);

    if (curl_result != CURLE_OK || http_code != 200 || sink.bytes_written == 0) {
        unlink(temp_path);
        return false;
    }

    snprintf(output_path, path_size, "%s", temp_path);
    if (output_size) {
        *output_size = sink.bytes_written;
    }
    return true;
}

static void extract_display_name(yyjson_val *user_obj, char *output, size_t output_size) {
    output[0] = '\0';
    if (!user_obj || !yyjson_is_obj(user_obj)) {
        snprintf(output, output_size, "Telegram");
        return;
    }
    yyjson_val *first_name_val = yyjson_obj_get(user_obj, "first_name");
    yyjson_val *last_name_val = yyjson_obj_get(user_obj, "last_name");
    const char *first_name = (first_name_val && yyjson_is_str(first_name_val)) ? yyjson_get_str(first_name_val) : "";
    const char *last_name = (last_name_val && yyjson_is_str(last_name_val)) ? yyjson_get_str(last_name_val) : "";
    if (first_name[0] != '\0' && last_name[0] != '\0') {
        snprintf(output, output_size, "%s %s", first_name, last_name);
    } else if (first_name[0] != '\0') {
        snprintf(output, output_size, "%s", first_name);
    } else {
        snprintf(output, output_size, "Telegram");
    }
}

static bool extract_incoming_file(yyjson_val *message_obj, TgIncoming *incoming) {
    static const char *MEDIA_FIELDS[] = {
        "document", "video", "video_note", "voice", "audio", "animation", "sticker", NULL
    };

    yyjson_val *photo_array = yyjson_obj_get(message_obj, "photo");
    if (photo_array && yyjson_is_arr(photo_array) && yyjson_arr_size(photo_array) > 0) {
        yyjson_val *largest_photo = yyjson_arr_get(photo_array, yyjson_arr_size(photo_array) - 1);
        snprintf(incoming->file_id, sizeof(incoming->file_id), "%s",
                 yyjson_get_str(yyjson_obj_get(largest_photo, "file_id")));
        snprintf(incoming->filename, sizeof(incoming->filename), "tg_%s.jpg",
                 yyjson_get_str(yyjson_obj_get(largest_photo, "file_unique_id")));
        snprintf(incoming->content_type, sizeof(incoming->content_type), "image/jpeg");
        incoming->is_file = true;
        return true;
    }

    for (int field_index = 0; MEDIA_FIELDS[field_index]; field_index++) {
        yyjson_val *media_obj = yyjson_obj_get(message_obj, MEDIA_FIELDS[field_index]);
        if (!media_obj || !yyjson_is_obj(media_obj)) {
            continue;
        }
        yyjson_val *file_id_val = yyjson_obj_get(media_obj, "file_id");
        if (!file_id_val || !yyjson_is_str(file_id_val)) {
            continue;
        }
        yyjson_val *mime_val = yyjson_obj_get(media_obj, "mime_type");
        yyjson_val *name_val = yyjson_obj_get(media_obj, "file_name");
        yyjson_val *unique_val = yyjson_obj_get(media_obj, "file_unique_id");
        const char *unique_id = (unique_val && yyjson_is_str(unique_val)) ? yyjson_get_str(unique_val) : "media";

        snprintf(incoming->file_id, sizeof(incoming->file_id), "%s", yyjson_get_str(file_id_val));
        snprintf(incoming->content_type, sizeof(incoming->content_type), "%s",
                 (mime_val && yyjson_is_str(mime_val)) ? yyjson_get_str(mime_val) : "application/octet-stream");
        if (name_val && yyjson_is_str(name_val)) {
            snprintf(incoming->filename, sizeof(incoming->filename), "%s", yyjson_get_str(name_val));
        } else {
            snprintf(incoming->filename, sizeof(incoming->filename), "%s_%s", MEDIA_FIELDS[field_index], unique_id);
        }
        incoming->is_file = true;
        return true;
    }

    return false;
}

static void handle_telegram_message(
    const Config *config,
    yyjson_val *message_obj,
    tg_message_callback callback,
    void *user_data
) {
    if (!message_obj || !yyjson_is_obj(message_obj)) {
        return;
    }
    yyjson_val *chat_obj = yyjson_obj_get(message_obj, "chat");
    yyjson_val *chat_id_val = chat_obj ? yyjson_obj_get(chat_obj, "id") : NULL;
    if (!chat_id_val || !yyjson_is_int(chat_id_val)) {
        return;
    }
    int64_t chat_id = yyjson_get_sint(chat_id_val);

    yyjson_val *thread_id_val = yyjson_obj_get(message_obj, "message_thread_id");
    yyjson_val *is_topic_val = yyjson_obj_get(message_obj, "is_topic_message");
    bool has_thread = (is_topic_val && yyjson_is_bool(is_topic_val) && yyjson_get_bool(is_topic_val) &&
                       thread_id_val && yyjson_is_int(thread_id_val));
    int64_t thread_id = has_thread ? yyjson_get_sint(thread_id_val) : 0;

    yyjson_val *text_val = yyjson_obj_get(message_obj, "text");
    const char *text = (text_val && yyjson_is_str(text_val)) ? yyjson_get_str(text_val) : "";

    if (strncmp(text, "/id", 3) == 0 && (text[3] == '\0' || text[3] == ' ' || text[3] == '@')) {
        char info_text[256];
        if (has_thread) {
            snprintf(info_text, sizeof(info_text), "Chat ID: %lld\nTopic thread_id: %lld",
                     (long long)chat_id, (long long)thread_id);
        } else {
            snprintf(info_text, sizeof(info_text), "Chat ID: %lld\nTopic thread_id: null (#General)",
                     (long long)chat_id);
        }
        tg_send_text(config, has_thread, thread_id, "", info_text);
        return;
    }

    if (strncmp(text, "/version", 8) == 0 && (text[8] == '\0' || text[8] == ' ' || text[8] == '@')) {
        const char *version_text =
            "xmppontg\n"
            "GPL V3.0\n"
            "all rights reserved\n"
            "creator: @qvkap\n"
            "https://github.com/qvkap/xmppontg.git";
        tg_send_text(config, has_thread, thread_id, "", version_text);
        return;
    }

    if (chat_id != config->tg_chat_id) {
        return;
    }

    if (!config->tg_allow_all_threads) {
        if (!has_thread) {
            if (!config->tg_allow_general) {
                return;
            }
        } else {
            bool thread_allowed = false;
            for (int idx = 0; idx < config->tg_allowed_thread_count; idx++) {
                if (config->tg_allowed_threads[idx] == thread_id) {
                    thread_allowed = true;
                    break;
                }
            }
            if (!thread_allowed) {
                return;
            }
        }
    }

    yyjson_val *from_user = yyjson_obj_get(message_obj, "from");
    yyjson_val *is_bot_val = from_user ? yyjson_obj_get(from_user, "is_bot") : NULL;
    if (is_bot_val && yyjson_is_bool(is_bot_val) && yyjson_get_bool(is_bot_val)) {
        return;
    }

    TgIncoming incoming;
    memset(&incoming, 0, sizeof(incoming));
    incoming.has_thread = has_thread;
    incoming.thread_id = thread_id;
    if (has_thread) {
        yyjson_val *reply_for_topic = yyjson_obj_get(message_obj, "reply_to_message");
        yyjson_val *created_obj = reply_for_topic ? yyjson_obj_get(reply_for_topic, "forum_topic_created") : NULL;
        yyjson_val *topic_name_val = created_obj ? yyjson_obj_get(created_obj, "name") : NULL;
        if (topic_name_val && yyjson_is_str(topic_name_val)) {
            snprintf(incoming.topic_name, sizeof(incoming.topic_name), "%s", yyjson_get_str(topic_name_val));
        }
    }
    extract_display_name(from_user, incoming.display_name, sizeof(incoming.display_name));

    yyjson_val *caption_val = yyjson_obj_get(message_obj, "caption");
    const char *caption = (caption_val && yyjson_is_str(caption_val)) ? yyjson_get_str(caption_val) : "";
    const char *body = text[0] != '\0' ? text : caption;

    char reply_prefix[512] = {0};
    yyjson_val *reply_obj = yyjson_obj_get(message_obj, "reply_to_message");
    if (reply_obj && yyjson_is_obj(reply_obj)) {
        char reply_author[128];
        extract_display_name(yyjson_obj_get(reply_obj, "from"), reply_author, sizeof(reply_author));
        yyjson_val *reply_text_val = yyjson_obj_get(reply_obj, "text");
        if (!reply_text_val) {
            reply_text_val = yyjson_obj_get(reply_obj, "caption");
        }
        if (reply_text_val && yyjson_is_str(reply_text_val)) {
            char snippet[65];
            snprintf(snippet, sizeof(snippet), "%.60s", yyjson_get_str(reply_text_val));
            snprintf(reply_prefix, sizeof(reply_prefix), "> %s: %s\n", reply_author, snippet);
        }
    }

    if (reply_prefix[0] != '\0' && body[0] != '\0') {
        snprintf(incoming.text, sizeof(incoming.text), "%s%s", reply_prefix, body);
    } else if (body[0] != '\0') {
        snprintf(incoming.text, sizeof(incoming.text), "%s", body);
    } else if (reply_prefix[0] != '\0') {
        snprintf(incoming.text, sizeof(incoming.text), "%s", reply_prefix);
    }

    extract_incoming_file(message_obj, &incoming);
    if (!incoming.is_file && incoming.text[0] == '\0') {
        return;
    }
    callback(&incoming, user_data);
}

void tg_poll_loop(
    const Config *config,
    volatile int *stop_flag,
    tg_message_callback callback,
    void *user_data
) {
    int64_t next_offset = 0;
    fprintf(stderr, "tg start polling for chat %lld\n", (long long)config->tg_chat_id);

    while (!(*stop_flag)) {
        char request_body[256];
        snprintf(request_body, sizeof(request_body),
                 "{\"offset\":%lld,\"timeout\":25,\"allowed_updates\":[\"message\"]}",
                 (long long)next_offset);
        MemoryBuffer response = {0};
        if (!tg_api_post_json(config, "getUpdates", request_body, &response) || !response.data) {
            free(response.data);
            if (!(*stop_flag)) {
                sleep(3);
            }
            continue;
        }

        yyjson_doc *json_doc = yyjson_read(response.data, response.length, 0);
        free(response.data);
        if (!json_doc) {
            continue;
        }

        yyjson_val *root = yyjson_doc_get_root(json_doc);
        yyjson_val *updates_array = yyjson_obj_get(root, "result");
        if (updates_array && yyjson_is_arr(updates_array)) {
            size_t update_index, update_count;
            yyjson_val *update_obj;
            yyjson_arr_foreach(updates_array, update_index, update_count, update_obj) {
                yyjson_val *update_id_val = yyjson_obj_get(update_obj, "update_id");
                if (update_id_val && yyjson_is_int(update_id_val)) {
                    int64_t update_id = yyjson_get_sint(update_id_val);
                    if (update_id >= next_offset) {
                        next_offset = update_id + 1;
                    }
                }
                yyjson_val *message_obj = yyjson_obj_get(update_obj, "message");
                if (message_obj) {
                    handle_telegram_message(config, message_obj, callback, user_data);
                }
            }
        }
        yyjson_doc_free(json_doc);
    }
}
