#ifndef OMEMO_H
#define OMEMO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct OmemoContext OmemoContext;

OmemoContext *omemo_create(const char *database_path);
void omemo_destroy(OmemoContext *context);

uint32_t omemo_get_device_id(const OmemoContext *context);

int omemo_build_bundle_iq(
    const OmemoContext *context,
    const char *iq_id,
    char *output_xml,
    size_t output_size
);

int omemo_build_devicelist_iq(
    const OmemoContext *context,
    const char *iq_id,
    const uint32_t *existing_ids,
    int existing_count,
    char *output_xml,
    size_t output_size
);

bool omemo_decrypt_message(
    OmemoContext *context,
    const char *sender_bare_jid,
    uint32_t sender_device_id,
    const char *key_base64,
    bool is_prekey,
    const char *iv_base64,
    const char *payload_base64,
    char *output_plaintext,
    size_t output_size
);

#endif
