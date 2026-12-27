#ifndef XMPP_H
#define XMPP_H

#include <stdbool.h>
#include <stddef.h>
#include "config.h"

typedef struct XmppClient XmppClient;

typedef void (*xmpp_muc_callback)(
    const char *room_jid,
    const char *nick,
    const char *body,
    const char *oob_url,
    void *user_data
);

XmppClient *xmpp_create(const Config *config, xmpp_muc_callback callback, void *user_data);
void xmpp_destroy(XmppClient *client);

void xmpp_run_loop(XmppClient *client, volatile int *stop_flag);

bool xmpp_send_muc(XmppClient *client, const char *room, const char *body, const char *oob_url);

bool xmpp_upload_file(
    XmppClient *client,
    const char *file_path,
    const char *filename,
    size_t file_size,
    const char *content_type,
    char *output_url,
    size_t url_size
);

#endif
