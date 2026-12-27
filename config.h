#ifndef CONFIG_H
#define CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_ROUTES 64

typedef struct {
    char key[128];
    bool has_thread;
    int64_t thread_id;
} HashRoute;

typedef struct {
    int64_t thread_id;
    char room[256];
    char tag[64];
} ThreadRoute;

typedef struct {
    bool has_default_thread;
    int64_t default_thread_id;
    char default_room[256];
    bool strip_matched_tag;

    HashRoute hashtags[MAX_ROUTES];
    int hashtag_count;

    HashRoute rooms[MAX_ROUTES];
    int room_count;

    ThreadRoute threads[MAX_ROUTES];
    int thread_count;
} TopicConfig;

typedef struct {
    char tg_bot_token[256];
    char tg_api_base[256];
    int64_t tg_chat_id;

    char xmpp_jid[256];
    char xmpp_user[128];
    char xmpp_domain[128];
    char xmpp_password[256];
    char xmpp_muc_room[256];
    char xmpp_muc_password[256];
    char xmpp_nick[128];
    char xmpp_host[256];
    int xmpp_port;

    bool tg_prefix_topic_tag;
    bool tg_allow_all_threads;
    bool tg_allow_general;
    int64_t tg_allowed_threads[MAX_ROUTES];
    int tg_allowed_thread_count;
    TopicConfig topics;
} Config;

int config_load(Config *config, const char *config_path);

void router_resolve_tg(
    const Config *config,
    const char *room_jid,
    const char *text,
    bool *has_thread,
    int64_t *thread_id,
    char *output_text,
    size_t output_size
);

bool router_resolve_xmpp(
    const Config *config,
    bool has_thread,
    int64_t thread_id,
    char *output_room,
    size_t room_size,
    char *output_tag,
    size_t tag_size
);

#endif
