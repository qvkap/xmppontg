#include "config.h"

#include <ctype.h>
#include "ini.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void copy_string(char *destination, size_t destination_size, const char *source) {
    if (!destination || destination_size == 0) {
        return;
    }
    if (!source) {
        destination[0] = '\0';
        return;
    }
    size_t source_length = strlen(source);
    if (source_length >= destination_size) {
        source_length = destination_size - 1;
    }
    memcpy(destination, source, source_length);
    destination[source_length] = '\0';
}

static char *trim_whitespace(char *text) {
    while (*text && isspace((unsigned char)*text)) {
        text++;
    }
    size_t length = strlen(text);
    while (length > 0 && isspace((unsigned char)text[length - 1])) {
        text[--length] = '\0';
    }
    return text;
}

static void lowercase_string(char *text) {
    for (; *text; text++) {
        *text = (char)tolower((unsigned char)*text);
    }
}

static void normalize_room_jid(char *destination, size_t destination_size, const char *raw_room) {
    const char *cursor = raw_room;
    while (*cursor && isspace((unsigned char)*cursor)) {
        cursor++;
    }
    if (strncasecmp(cursor, "xmpp:", 5) == 0) {
        cursor += 5;
    }
    copy_string(destination, destination_size, cursor);
    char *query_start = strchr(destination, '?');
    if (query_start) {
        *query_start = '\0';
    }
    char *comma_pos = strchr(destination, ',');
    if (comma_pos) {
        *comma_pos = '\0';
    }
    trim_whitespace(destination);
}

static bool parse_boolean(const char *value, bool default_value) {
    if (!value || value[0] == '\0') {
        return default_value;
    }
    return strcasecmp(value, "1") == 0 ||
           strcasecmp(value, "true") == 0 ||
           strcasecmp(value, "yes") == 0 ||
           strcasecmp(value, "on") == 0;
}

static int ini_entry_handler(void *user_data, const char *name, const char *value) {
    Config *config = (Config *)user_data;
    TopicConfig *topics = &config->topics;
    const char *safe_value = value ? value : "";

    if (strcmp(name, "tg_bot_token") == 0) {
        copy_string(config->tg_bot_token, sizeof(config->tg_bot_token), safe_value);
    } else if (strcmp(name, "tg_api_base") == 0 && safe_value[0] != '\0') {
        copy_string(config->tg_api_base, sizeof(config->tg_api_base), safe_value);
        size_t base_length = strlen(config->tg_api_base);
        while (base_length > 0 && config->tg_api_base[base_length - 1] == '/') {
            config->tg_api_base[--base_length] = '\0';
        }
    } else if (strcmp(name, "tg_chat_id") == 0) {
        config->tg_chat_id = strtoll(safe_value, NULL, 10);
    } else if (strcmp(name, "tg_prefix_topic_tag") == 0) {
        config->tg_prefix_topic_tag = parse_boolean(safe_value, true);
    } else if (strcmp(name, "allowed_threads") == 0) {
        config->tg_allow_all_threads = false;
        config->tg_allow_general = false;
        config->tg_allowed_thread_count = 0;
        char copy[512];
        copy_string(copy, sizeof(copy), safe_value);
        char *token = strtok(copy, ",");
        while (token) {
            char *trimmed = trim_whitespace(token);
            if (trimmed[0] != '\0') {
                if (strcasecmp(trimmed, "all") == 0 || strcmp(trimmed, "*") == 0) {
                    config->tg_allow_all_threads = true;
                } else if (strcasecmp(trimmed, "general") == 0 ||
                           strcasecmp(trimmed, "null") == 0 ||
                           strcmp(trimmed, "0") == 0) {
                    config->tg_allow_general = true;
                } else if (config->tg_allowed_thread_count < MAX_ROUTES) {
                    config->tg_allowed_threads[config->tg_allowed_thread_count++] =
                        strtoll(trimmed, NULL, 10);
                }
            }
            token = strtok(NULL, ",");
        }
    } else if (strcmp(name, "xmpp_jid") == 0) {
        copy_string(config->xmpp_jid, sizeof(config->xmpp_jid), safe_value);
    } else if (strcmp(name, "xmpp_password") == 0) {
        copy_string(config->xmpp_password, sizeof(config->xmpp_password), safe_value);
    } else if (strcmp(name, "xmpp_muc_room") == 0) {
        normalize_room_jid(config->xmpp_muc_room, sizeof(config->xmpp_muc_room), safe_value);
    } else if (strcmp(name, "xmpp_muc_password") == 0) {
        copy_string(config->xmpp_muc_password, sizeof(config->xmpp_muc_password), safe_value);
    } else if (strcmp(name, "xmpp_nick") == 0 && safe_value[0] != '\0') {
        copy_string(config->xmpp_nick, sizeof(config->xmpp_nick), safe_value);
    } else if (strcmp(name, "xmpp_host") == 0) {
        copy_string(config->xmpp_host, sizeof(config->xmpp_host), safe_value);
    } else if (strcmp(name, "xmpp_port") == 0 && safe_value[0] != '\0') {
        config->xmpp_port = atoi(safe_value);
    } else if (strcmp(name, "default_thread_id") == 0 && safe_value[0] != '\0') {
        topics->has_default_thread = true;
        topics->default_thread_id = strtoll(safe_value, NULL, 10);
    } else if (strcmp(name, "default_room") == 0) {
        normalize_room_jid(topics->default_room, sizeof(topics->default_room), safe_value);
    } else if (strcmp(name, "strip_matched_tag") == 0) {
        topics->strip_matched_tag = parse_boolean(safe_value, false);
    } else if (strncmp(name, "hashtag.", 8) == 0 && topics->hashtag_count < MAX_ROUTES) {
        HashRoute *route = &topics->hashtags[topics->hashtag_count++];
        const char *tag_name = name + 8;
        if (tag_name[0] == '#') {
            copy_string(route->key, sizeof(route->key), tag_name);
        } else {
            snprintf(route->key, sizeof(route->key), "#%s", tag_name);
        }
        lowercase_string(route->key);
        if (safe_value[0] != '\0' && strcasecmp(safe_value, "null") != 0) {
            route->has_thread = true;
            route->thread_id = strtoll(safe_value, NULL, 10);
        }
    } else if (strncmp(name, "room.", 5) == 0 && topics->room_count < MAX_ROUTES) {
        HashRoute *route = &topics->rooms[topics->room_count++];
        normalize_room_jid(route->key, sizeof(route->key), name + 5);
        lowercase_string(route->key);
        if (safe_value[0] != '\0' && strcasecmp(safe_value, "null") != 0) {
            route->has_thread = true;
            route->thread_id = strtoll(safe_value, NULL, 10);
        }
    } else if (strncmp(name, "thread.", 7) == 0 && topics->thread_count < MAX_ROUTES) {
        ThreadRoute *route = &topics->threads[topics->thread_count++];
        route->thread_id = strtoll(name + 7, NULL, 10);
        const char *separator = strchr(safe_value, '|');
        if (separator) {
            char room_part[256];
            size_t room_length = (size_t)(separator - safe_value);
            if (room_length >= sizeof(room_part)) {
                room_length = sizeof(room_part) - 1;
            }
            memcpy(room_part, safe_value, room_length);
            room_part[room_length] = '\0';
            normalize_room_jid(route->room, sizeof(route->room), room_part);
            copy_string(route->tag, sizeof(route->tag), separator + 1);
            trim_whitespace(route->tag);
        } else {
            normalize_room_jid(route->room, sizeof(route->room), safe_value);
        }
    }

    return 1;
}

int config_load(Config *config, const char *config_path) {
    memset(config, 0, sizeof(*config));
    copy_string(config->tg_api_base, sizeof(config->tg_api_base), "https://api.telegram.org");
    copy_string(config->xmpp_nick, sizeof(config->xmpp_nick), "tg-bridge");
    config->xmpp_port = 5222;
    config->tg_prefix_topic_tag = true;
    config->tg_allow_all_threads = true;
    config->tg_allow_general = true;

    int parse_result = ini_parse(config_path, ini_entry_handler, config);
    if (parse_result < 0) {
        fprintf(stderr, "Cannot open config file: %s\n", config_path);
        return -1;
    }
    if (parse_result > 0) {
        fprintf(stderr, "Syntax error in %s at line %d\n", config_path, parse_result);
        return -1;
    }

    char bare_jid[256];
    copy_string(bare_jid, sizeof(bare_jid), config->xmpp_jid);
    char *resource_slash = strchr(bare_jid, '/');
    if (resource_slash) {
        *resource_slash = '\0';
    }
    char *at_sign = strchr(bare_jid, '@');
    if (at_sign) {
        *at_sign = '\0';
        copy_string(config->xmpp_user, sizeof(config->xmpp_user), bare_jid);
        copy_string(config->xmpp_domain, sizeof(config->xmpp_domain), at_sign + 1);
    }

    if (config->xmpp_muc_room[0] == '\0' && config->topics.default_room[0] != '\0') {
        copy_string(config->xmpp_muc_room, sizeof(config->xmpp_muc_room), config->topics.default_room);
    }
    if (config->xmpp_host[0] == '\0') {
        copy_string(config->xmpp_host, sizeof(config->xmpp_host), config->xmpp_domain);
    }

    if (config->tg_bot_token[0] == '\0' || config->tg_chat_id == 0 ||
        config->xmpp_user[0] == '\0' || config->xmpp_domain[0] == '\0' ||
        config->xmpp_password[0] == '\0' || config->xmpp_muc_room[0] == '\0') {
        fprintf(stderr, "Missing required configuration values in %s\n", config_path);
        return -1;
    }

    return 0;
}

static bool is_hashtag_byte(unsigned char byte_value) {
    return isalnum(byte_value) || byte_value == '_' || byte_value == '-' || byte_value >= 0x80;
}

void router_resolve_tg(
    const Config *config,
    const char *room_jid,
    const char *text,
    bool *has_thread,
    int64_t *thread_id,
    char *output_text,
    size_t output_size
) {
    copy_string(output_text, output_size, text);
    *has_thread = config->topics.has_default_thread;
    *thread_id = config->topics.default_thread_id;

    const char *cursor = text;
    while ((cursor = strchr(cursor, '#')) != NULL) {
        if (cursor > text && is_hashtag_byte((unsigned char)cursor[-1])) {
            cursor++;
            continue;
        }
        const char *tag_end = cursor + 1;
        while (*tag_end && is_hashtag_byte((unsigned char)*tag_end)) {
            tag_end++;
        }
        size_t tag_length = (size_t)(tag_end - cursor);
        if (tag_length > 1 && tag_length < 120) {
            char matched_tag[128];
            memcpy(matched_tag, cursor, tag_length);
            matched_tag[tag_length] = '\0';
            lowercase_string(matched_tag);
            for (int route_index = 0; route_index < config->topics.hashtag_count; route_index++) {
                if (strcmp(config->topics.hashtags[route_index].key, matched_tag) == 0) {
                    *has_thread = config->topics.hashtags[route_index].has_thread;
                    *thread_id = config->topics.hashtags[route_index].thread_id;
                    if (config->topics.strip_matched_tag) {
                        size_t prefix_length = (size_t)(cursor - text);
                        const char *after_tag = tag_end;
                        while (*after_tag == ' ' || *after_tag == '\t') {
                            after_tag++;
                        }
                        if (prefix_length + strlen(after_tag) + 1 < output_size) {
                            memcpy(output_text, text, prefix_length);
                            strcpy(output_text + prefix_length, after_tag);
                            trim_whitespace(output_text);
                            if (output_text[0] == '\0') {
                                copy_string(output_text, output_size, text);
                            }
                        }
                    }
                    return;
                }
            }
        }
        cursor = tag_end;
    }

    char normalized_room[256];
    copy_string(normalized_room, sizeof(normalized_room), room_jid);
    lowercase_string(normalized_room);
    for (int room_index = 0; room_index < config->topics.room_count; room_index++) {
        if (strcmp(config->topics.rooms[room_index].key, normalized_room) == 0) {
            *has_thread = config->topics.rooms[room_index].has_thread;
            *thread_id = config->topics.rooms[room_index].thread_id;
            return;
        }
    }
}

bool router_resolve_xmpp(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    char *output_room,
    size_t room_size,
    char *output_tag,
    size_t tag_size
) {
    output_room[0] = '\0';
    output_tag[0] = '\0';

    if (has_thread) {
        for (int thread_index = 0; thread_index < config->topics.thread_count; thread_index++) {
            const ThreadRoute *route = &config->topics.threads[thread_index];
            if (route->thread_id == thread_id) {
                if (route->room[0] != '\0') {
                    copy_string(output_room, room_size, route->room);
                }
                if (config->tg_prefix_topic_tag && route->tag[0] != '\0') {
                    copy_string(output_tag, tag_size, route->tag);
                }
                break;
            }
        }
        if (output_tag[0] == '\0' && config->tg_prefix_topic_tag) {
            for (int route_index = 0; route_index < config->topics.hashtag_count; route_index++) {
                const HashRoute *route = &config->topics.hashtags[route_index];
                if (route->has_thread && route->thread_id == thread_id) {
                    copy_string(output_tag, tag_size, route->key);
                    break;
                }
            }
        }
    }

    if (output_room[0] == '\0') {
        if (config->topics.default_room[0] != '\0') {
            copy_string(output_room, room_size, config->topics.default_room);
        } else if (config->xmpp_muc_room[0] != '\0') {
            copy_string(output_room, room_size, config->xmpp_muc_room);
        }
    }

    return output_room[0] != '\0';
}
