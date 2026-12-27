#define _POSIX_C_SOURCE 200809L
#include "omemo.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <signal/curve.h>
#include <signal/key_helper.h>
#include <signal/protocol.h>
#include <signal/session_cipher.h>
#include <signal/signal_protocol.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define OMEMO_PREKEY_COUNT 25
#define OMEMO_SIGNED_PREKEY_ID 1

struct OmemoContext {
    sqlite3 *db;
    signal_context *signal_ctx;
    signal_protocol_store_context *store_ctx;
    uint32_t device_id;
    uint32_t registration_id;
    int32_t next_prekey_id;
};

static int crypto_random(uint8_t *data, size_t length, void *user_data) {
    (void)user_data;
    return RAND_bytes(data, (int)length) == 1 ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

typedef struct {
    EVP_MAC *mac;
    EVP_MAC_CTX *ctx;
} HmacState;

static int crypto_hmac_init(void **hmac_context, const uint8_t *key, size_t key_len, void *user_data) {
    (void)user_data;
    HmacState *state = calloc(1, sizeof(*state));
    if (!state) return SG_ERR_NOMEM;
    state->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!state->mac) { free(state); return SG_ERR_UNKNOWN; }
    state->ctx = EVP_MAC_CTX_new(state->mac);
    if (!state->ctx) { EVP_MAC_free(state->mac); free(state); return SG_ERR_UNKNOWN; }
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_end()
    };
    if (EVP_MAC_init(state->ctx, key, key_len, params) != 1) {
        EVP_MAC_CTX_free(state->ctx);
        EVP_MAC_free(state->mac);
        free(state);
        return SG_ERR_UNKNOWN;
    }
    *hmac_context = state;
    return SG_SUCCESS;
}

static int crypto_hmac_update(void *hmac_context, const uint8_t *data, size_t data_len, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    return EVP_MAC_update(state->ctx, data, data_len) == 1 ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int crypto_hmac_final(void *hmac_context, signal_buffer **output, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    uint8_t digest[32];
    size_t out_len = 0;
    if (EVP_MAC_final(state->ctx, digest, &out_len, sizeof(digest)) != 1) return SG_ERR_UNKNOWN;
    *output = signal_buffer_create(digest, out_len);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static void crypto_hmac_cleanup(void *hmac_context, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    if (state) {
        if (state->ctx) EVP_MAC_CTX_free(state->ctx);
        if (state->mac) EVP_MAC_free(state->mac);
        free(state);
    }
}

static int crypto_sha512_init(void **digest_context, void *user_data) {
    (void)user_data;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return SG_ERR_NOMEM;
    if (EVP_DigestInit_ex(ctx, EVP_sha512(), NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        return SG_ERR_UNKNOWN;
    }
    *digest_context = ctx;
    return SG_SUCCESS;
}

static int crypto_sha512_update(void *digest_context, const uint8_t *data, size_t data_len, void *user_data) {
    (void)user_data;
    return EVP_DigestUpdate((EVP_MD_CTX *)digest_context, data, data_len) == 1 ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int crypto_sha512_final(void *digest_context, signal_buffer **output, void *user_data) {
    (void)user_data;
    uint8_t digest[64];
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex((EVP_MD_CTX *)digest_context, digest, &out_len) != 1) return SG_ERR_UNKNOWN;
    *output = signal_buffer_create(digest, out_len);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static void crypto_sha512_cleanup(void *digest_context, void *user_data) {
    (void)user_data;
    if (digest_context) EVP_MD_CTX_free((EVP_MD_CTX *)digest_context);
}

static const EVP_CIPHER *pick_cipher(int cipher, size_t key_len) {
    if (cipher == SG_CIPHER_AES_CBC_PKCS5) {
        if (key_len == 16) return EVP_aes_128_cbc();
        if (key_len == 24) return EVP_aes_192_cbc();
        if (key_len == 32) return EVP_aes_256_cbc();
    } else if (cipher == SG_CIPHER_AES_CTR_NOPADDING) {
        if (key_len == 16) return EVP_aes_128_ctr();
        if (key_len == 24) return EVP_aes_192_ctr();
        if (key_len == 32) return EVP_aes_256_ctr();
    }
    return NULL;
}

static int crypto_crypt(
    bool do_encrypt,
    signal_buffer **output,
    int cipher,
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    const uint8_t *input, size_t input_len
) {
    (void)iv_len;
    const EVP_CIPHER *evp_cipher = pick_cipher(cipher, key_len);
    if (!evp_cipher) return SG_ERR_UNKNOWN;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return SG_ERR_NOMEM;

    int ok = do_encrypt
        ? EVP_EncryptInit_ex(ctx, evp_cipher, NULL, key, iv)
        : EVP_DecryptInit_ex(ctx, evp_cipher, NULL, key, iv);
    if (ok != 1) { EVP_CIPHER_CTX_free(ctx); return SG_ERR_UNKNOWN; }

    if (cipher == SG_CIPHER_AES_CTR_NOPADDING) {
        EVP_CIPHER_CTX_set_padding(ctx, 0);
    }

    size_t out_cap = input_len + 32;
    uint8_t *out_buf = malloc(out_cap);
    if (!out_buf) { EVP_CIPHER_CTX_free(ctx); return SG_ERR_NOMEM; }

    int len1 = 0, len2 = 0;
    ok = do_encrypt
        ? EVP_EncryptUpdate(ctx, out_buf, &len1, input, (int)input_len)
        : EVP_DecryptUpdate(ctx, out_buf, &len1, input, (int)input_len);
    if (ok == 1) {
        ok = do_encrypt
            ? EVP_EncryptFinal_ex(ctx, out_buf + len1, &len2)
            : EVP_DecryptFinal_ex(ctx, out_buf + len1, &len2);
    }
    EVP_CIPHER_CTX_free(ctx);

    if (ok != 1) { free(out_buf); return SG_ERR_UNKNOWN; }
    *output = signal_buffer_create(out_buf, (size_t)(len1 + len2));
    free(out_buf);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static int crypto_encrypt(
    signal_buffer **output, int cipher,
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    const uint8_t *plaintext, size_t plaintext_len,
    void *user_data
) {
    (void)user_data;
    return crypto_crypt(true, output, cipher, key, key_len, iv, iv_len, plaintext, plaintext_len);
}

static int crypto_decrypt(
    signal_buffer **output, int cipher,
    const uint8_t *key, size_t key_len,
    const uint8_t *iv, size_t iv_len,
    const uint8_t *ciphertext, size_t ciphertext_len,
    void *user_data
) {
    (void)user_data;
    return crypto_crypt(false, output, cipher, key, key_len, iv, iv_len, ciphertext, ciphertext_len);
}

static int store_load_session(signal_buffer **record, signal_buffer **user_record, const signal_protocol_address *address, void *user_data) {
    (void)user_record;
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT record FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_text(stmt, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, address->device_id);
    int result = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int blob_len = sqlite3_column_bytes(stmt, 0);
        *record = signal_buffer_create(blob, (size_t)blob_len);
        result = 1;
    }
    sqlite3_finalize(stmt);
    return result;
}

static int store_get_sub_device_sessions(signal_int_list **sessions, const char *name, size_t name_len, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    signal_int_list *list = signal_int_list_alloc();
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT device_id FROM sessions WHERE name = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, name, (int)name_len, SQLITE_STATIC);
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            signal_int_list_push_back(list, sqlite3_column_int(stmt, 0));
        }
        sqlite3_finalize(stmt);
    }
    *sessions = list;
    return (int)signal_int_list_size(list);
}

static int store_session(const signal_protocol_address *address, uint8_t *record, size_t record_len, uint8_t *user_record, size_t user_record_len, void *user_data) {
    (void)user_record;
    (void)user_record_len;
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "INSERT OR REPLACE INTO sessions (name, device_id, record) VALUES (?, ?, ?)";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_text(stmt, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, address->device_id);
    sqlite3_bind_blob(stmt, 3, record, (int)record_len, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int store_contains_session(const signal_protocol_address *address, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, address->device_id);
    int exists = (sqlite3_step(stmt) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(stmt);
    return exists;
}

static int store_delete_session(const signal_protocol_address *address, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "DELETE FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, address->device_id);
    sqlite3_step(stmt);
    int changes = sqlite3_changes(ctx->db);
    sqlite3_finalize(stmt);
    return changes;
}

static int store_delete_all_sessions(const char *name, size_t name_len, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "DELETE FROM sessions WHERE name = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_text(stmt, 1, name, (int)name_len, SQLITE_STATIC);
    sqlite3_step(stmt);
    int changes = sqlite3_changes(ctx->db);
    sqlite3_finalize(stmt);
    return changes;
}

static int prekey_load(signal_buffer **record, uint32_t pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT record FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_INVALID_KEY_ID;
    sqlite3_bind_int(stmt, 1, (int)pre_key_id);
    int rc = SG_ERR_INVALID_KEY_ID;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int blob_len = sqlite3_column_bytes(stmt, 0);
        *record = signal_buffer_create(blob, (size_t)blob_len);
        rc = SG_SUCCESS;
    }
    sqlite3_finalize(stmt);
    return rc;
}

static int prekey_store(uint32_t pre_key_id, uint8_t *record, size_t record_len, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "INSERT OR REPLACE INTO prekeys (id, record) VALUES (?, ?)";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_int(stmt, 1, (int)pre_key_id);
    sqlite3_bind_blob(stmt, 2, record, (int)record_len, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int prekey_contains(uint32_t pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_int(stmt, 1, (int)pre_key_id);
    int exists = (sqlite3_step(stmt) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(stmt);
    return exists;
}

static int prekey_remove(uint32_t pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "DELETE FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_int(stmt, 1, (int)pre_key_id);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return SG_SUCCESS;
}

static int spk_load(signal_buffer **record, uint32_t signed_pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT record FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_INVALID_KEY_ID;
    sqlite3_bind_int(stmt, 1, (int)signed_pre_key_id);
    int rc = SG_ERR_INVALID_KEY_ID;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int blob_len = sqlite3_column_bytes(stmt, 0);
        *record = signal_buffer_create(blob, (size_t)blob_len);
        rc = SG_SUCCESS;
    }
    sqlite3_finalize(stmt);
    return rc;
}

static int spk_store(uint32_t signed_pre_key_id, uint8_t *record, size_t record_len, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "INSERT OR REPLACE INTO signed_prekeys (id, record) VALUES (?, ?)";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_int(stmt, 1, (int)signed_pre_key_id);
    sqlite3_bind_blob(stmt, 2, record, (int)record_len, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int spk_contains(uint32_t signed_pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT 1 FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_int(stmt, 1, (int)signed_pre_key_id);
    int exists = (sqlite3_step(stmt) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(stmt);
    return exists;
}

static int spk_remove(uint32_t signed_pre_key_id, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "DELETE FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_int(stmt, 1, (int)signed_pre_key_id);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return SG_SUCCESS;
}

static int id_get_key_pair(signal_buffer **public_data, signal_buffer **private_data, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "SELECT identity_public, identity_private FROM meta WHERE id = 1";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    int rc = SG_ERR_UNKNOWN;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        *public_data = signal_buffer_create(sqlite3_column_blob(stmt, 0), (size_t)sqlite3_column_bytes(stmt, 0));
        *private_data = signal_buffer_create(sqlite3_column_blob(stmt, 1), (size_t)sqlite3_column_bytes(stmt, 1));
        rc = SG_SUCCESS;
    }
    sqlite3_finalize(stmt);
    return rc;
}

static int id_get_local_reg_id(void *user_data, uint32_t *registration_id) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    *registration_id = ctx->registration_id;
    return SG_SUCCESS;
}

static int id_save_identity(const signal_protocol_address *address, uint8_t *key_data, size_t key_len, void *user_data) {
    OmemoContext *ctx = (OmemoContext *)user_data;
    sqlite3_stmt *stmt = NULL;
    const char *sql = "INSERT OR REPLACE INTO identities (name, device_id, key_data) VALUES (?, ?, ?)";
    if (sqlite3_prepare_v2(ctx->db, sql, -1, &stmt, NULL) != SQLITE_OK) return SG_ERR_UNKNOWN;
    sqlite3_bind_text(stmt, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 2, address->device_id);
    sqlite3_bind_blob(stmt, 3, key_data, (int)key_len, SQLITE_STATIC);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int id_is_trusted(const signal_protocol_address *address, uint8_t *key_data, size_t key_len, void *user_data) {
    (void)address;
    (void)key_data;
    (void)key_len;
    (void)user_data;
    return 1;
}

static int base64_encode_buf(const uint8_t *input, size_t input_len, char *output, size_t output_size) {
    if (output_size < ((input_len + 2) / 3) * 4 + 1) return -1;
    return EVP_EncodeBlock((unsigned char *)output, input, (int)input_len);
}

static int base64_decode_buf(const char *input, uint8_t *output, size_t output_size) {
    size_t len = strlen(input);
    if (len == 0) return 0;
    char *clean = malloc(len + 1);
    if (!clean) return -1;
    size_t clen = 0;
    for (size_t i = 0; i < len; i++) {
        if (input[i] != '\n' && input[i] != '\r' && input[i] != ' ' && input[i] != '\t') {
            clean[clen++] = input[i];
        }
    }
    clean[clen] = '\0';
    if (output_size < (clen / 4) * 3 + 4) { free(clean); return -1; }
    int n = EVP_DecodeBlock(output, (const unsigned char *)clean, (int)clen);
    if (n >= 0) {
        if (clen >= 1 && clean[clen - 1] == '=') n--;
        if (clen >= 2 && clean[clen - 2] == '=') n--;
    }
    free(clean);
    return n;
}

static bool init_database(OmemoContext *ctx) {
    const char *schema =
        "CREATE TABLE IF NOT EXISTS meta ("
        "  id INTEGER PRIMARY KEY CHECK (id = 1),"
        "  device_id INTEGER NOT NULL,"
        "  registration_id INTEGER NOT NULL,"
        "  identity_public BLOB NOT NULL,"
        "  identity_private BLOB NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL);"
        "CREATE TABLE IF NOT EXISTS signed_prekeys (id INTEGER PRIMARY KEY, record BLOB NOT NULL);"
        "CREATE TABLE IF NOT EXISTS sessions (name TEXT NOT NULL, device_id INTEGER NOT NULL, record BLOB NOT NULL, PRIMARY KEY (name, device_id));"
        "CREATE TABLE IF NOT EXISTS identities (name TEXT NOT NULL, device_id INTEGER NOT NULL, key_data BLOB NOT NULL, PRIMARY KEY (name, device_id));";
    if (sqlite3_exec(ctx->db, schema, NULL, NULL, NULL) != SQLITE_OK) return false;

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(ctx->db, "SELECT device_id, registration_id FROM meta WHERE id = 1", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            ctx->device_id = (uint32_t)sqlite3_column_int(stmt, 0);
            ctx->registration_id = (uint32_t)sqlite3_column_int(stmt, 1);
            sqlite3_finalize(stmt);
            return true;
        }
        sqlite3_finalize(stmt);
    }

    uint32_t dev_id = 0;
    RAND_bytes((unsigned char *)&dev_id, sizeof(dev_id));
    dev_id = (dev_id & 0x7FFFFFFFu) | 1u;

    uint32_t reg_id = 0;
    signal_protocol_key_helper_generate_registration_id(&reg_id, 0, ctx->signal_ctx);

    ratchet_identity_key_pair *identity_pair = NULL;
    if (signal_protocol_key_helper_generate_identity_key_pair(&identity_pair, ctx->signal_ctx) != SG_SUCCESS) {
        return false;
    }

    signal_buffer *pub_buf = NULL, *priv_buf = NULL;
    ec_public_key_serialize(&pub_buf, ratchet_identity_key_pair_get_public(identity_pair));
    ec_private_key_serialize(&priv_buf, ratchet_identity_key_pair_get_private(identity_pair));

    if (sqlite3_prepare_v2(ctx->db,
        "INSERT INTO meta (id, device_id, registration_id, identity_public, identity_private) VALUES (1, ?, ?, ?, ?)",
        -1, &stmt, NULL) != SQLITE_OK) {
        signal_buffer_free(pub_buf);
        signal_buffer_free(priv_buf);
        SIGNAL_UNREF(identity_pair);
        return false;
    }
    sqlite3_bind_int(stmt, 1, (int)dev_id);
    sqlite3_bind_int(stmt, 2, (int)reg_id);
    sqlite3_bind_blob(stmt, 3, signal_buffer_data(pub_buf), (int)signal_buffer_len(pub_buf), SQLITE_STATIC);
    sqlite3_bind_blob(stmt, 4, signal_buffer_data(priv_buf), (int)signal_buffer_len(priv_buf), SQLITE_STATIC);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    signal_buffer_free(pub_buf);
    signal_buffer_free(priv_buf);

    ctx->device_id = dev_id;
    ctx->registration_id = reg_id;

    session_signed_pre_key *signed_prekey = NULL;
    uint64_t timestamp = (uint64_t)time(NULL) * 1000ULL;
    if (signal_protocol_key_helper_generate_signed_pre_key(&signed_prekey, identity_pair, OMEMO_SIGNED_PREKEY_ID, timestamp, ctx->signal_ctx) == SG_SUCCESS) {
        signal_buffer *spk_buf = NULL;
        session_signed_pre_key_serialize(&spk_buf, signed_prekey);
        spk_store(OMEMO_SIGNED_PREKEY_ID, signal_buffer_data(spk_buf), signal_buffer_len(spk_buf), ctx);
        signal_buffer_free(spk_buf);
        SIGNAL_UNREF(signed_prekey);
    }

    signal_protocol_key_helper_pre_key_list_node *prekeys = NULL;
    if (signal_protocol_key_helper_generate_pre_keys(&prekeys, 1, OMEMO_PREKEY_COUNT, ctx->signal_ctx) == SG_SUCCESS) {
        for (signal_protocol_key_helper_pre_key_list_node *node = prekeys; node; node = signal_protocol_key_helper_key_list_next(node)) {
            session_pre_key *pk = signal_protocol_key_helper_key_list_element(node);
            signal_buffer *pk_buf = NULL;
            session_pre_key_serialize(&pk_buf, pk);
            prekey_store(session_pre_key_get_id(pk), signal_buffer_data(pk_buf), signal_buffer_len(pk_buf), ctx);
            signal_buffer_free(pk_buf);
        }
        signal_protocol_key_helper_key_list_free(prekeys);
    }

    SIGNAL_UNREF(identity_pair);
    return true;
}

OmemoContext *omemo_create(const char *database_path) {
    OmemoContext *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    if (sqlite3_open(database_path, &ctx->db) != SQLITE_OK) {
        free(ctx);
        return NULL;
    }

    if (signal_context_create(&ctx->signal_ctx, ctx) != SG_SUCCESS) {
        sqlite3_close(ctx->db);
        free(ctx);
        return NULL;
    }

    signal_crypto_provider provider = {
        .random_func = crypto_random,
        .hmac_sha256_init_func = crypto_hmac_init,
        .hmac_sha256_update_func = crypto_hmac_update,
        .hmac_sha256_final_func = crypto_hmac_final,
        .hmac_sha256_cleanup_func = crypto_hmac_cleanup,
        .sha512_digest_init_func = crypto_sha512_init,
        .sha512_digest_update_func = crypto_sha512_update,
        .sha512_digest_final_func = crypto_sha512_final,
        .sha512_digest_cleanup_func = crypto_sha512_cleanup,
        .encrypt_func = crypto_encrypt,
        .decrypt_func = crypto_decrypt,
        .user_data = ctx
    };
    signal_context_set_crypto_provider(ctx->signal_ctx, &provider);

    if (signal_protocol_store_context_create(&ctx->store_ctx, ctx->signal_ctx) != SG_SUCCESS) {
        signal_context_destroy(ctx->signal_ctx);
        sqlite3_close(ctx->db);
        free(ctx);
        return NULL;
    }

    signal_protocol_session_store session_store = {
        .load_session_func = store_load_session,
        .get_sub_device_sessions_func = store_get_sub_device_sessions,
        .store_session_func = store_session,
        .contains_session_func = store_contains_session,
        .delete_session_func = store_delete_session,
        .delete_all_sessions_func = store_delete_all_sessions,
        .destroy_func = NULL,
        .user_data = ctx
    };
    signal_protocol_pre_key_store pre_key_store = {
        .load_pre_key = prekey_load,
        .store_pre_key = prekey_store,
        .contains_pre_key = prekey_contains,
        .remove_pre_key = prekey_remove,
        .destroy_func = NULL,
        .user_data = ctx
    };
    signal_protocol_signed_pre_key_store signed_pre_key_store = {
        .load_signed_pre_key = spk_load,
        .store_signed_pre_key = spk_store,
        .contains_signed_pre_key = spk_contains,
        .remove_signed_pre_key = spk_remove,
        .destroy_func = NULL,
        .user_data = ctx
    };
    signal_protocol_identity_key_store identity_store = {
        .get_identity_key_pair = id_get_key_pair,
        .get_local_registration_id = id_get_local_reg_id,
        .save_identity = id_save_identity,
        .is_trusted_identity = id_is_trusted,
        .destroy_func = NULL,
        .user_data = ctx
    };

    signal_protocol_store_context_set_session_store(ctx->store_ctx, &session_store);
    signal_protocol_store_context_set_pre_key_store(ctx->store_ctx, &pre_key_store);
    signal_protocol_store_context_set_signed_pre_key_store(ctx->store_ctx, &signed_pre_key_store);
    signal_protocol_store_context_set_identity_key_store(ctx->store_ctx, &identity_store);

    if (!init_database(ctx)) {
        omemo_destroy(ctx);
        return NULL;
    }

    fprintf(stderr, "xmpp omemo initialized device_id=%u\n", ctx->device_id);
    return ctx;
}

void omemo_destroy(OmemoContext *ctx) {
    if (!ctx) return;
    if (ctx->store_ctx) signal_protocol_store_context_destroy(ctx->store_ctx);
    if (ctx->signal_ctx) signal_context_destroy(ctx->signal_ctx);
    if (ctx->db) sqlite3_close(ctx->db);
    free(ctx);
}

uint32_t omemo_get_device_id(const OmemoContext *ctx) {
    return ctx ? ctx->device_id : 0;
}

int omemo_build_bundle_iq(const OmemoContext *ctx, const char *iq_id, char *out, size_t out_size) {
    signal_buffer *id_pub = NULL, *id_priv = NULL;
    if (id_get_key_pair(&id_pub, &id_priv, (void *)ctx) != SG_SUCCESS) return -1;
    signal_buffer_free(id_priv);

    signal_buffer *spk_rec = NULL;
    if (spk_load(&spk_rec, OMEMO_SIGNED_PREKEY_ID, (void *)ctx) != SG_SUCCESS) {
        signal_buffer_free(id_pub);
        return -1;
    }
    session_signed_pre_key *spk = NULL;
    session_signed_pre_key_deserialize(&spk, signal_buffer_data(spk_rec), signal_buffer_len(spk_rec), ctx->signal_ctx);
    signal_buffer_free(spk_rec);

    signal_buffer *spk_pub = NULL;
    ec_public_key_serialize(&spk_pub, ec_key_pair_get_public(session_signed_pre_key_get_key_pair(spk)));

    char id_b64[256], spk_b64[256], sig_b64[256];
    base64_encode_buf(signal_buffer_data(id_pub), signal_buffer_len(id_pub), id_b64, sizeof(id_b64));
    base64_encode_buf(signal_buffer_data(spk_pub), signal_buffer_len(spk_pub), spk_b64, sizeof(spk_b64));
    base64_encode_buf(session_signed_pre_key_get_signature(spk), session_signed_pre_key_get_signature_len(spk), sig_b64, sizeof(sig_b64));

    signal_buffer_free(id_pub);
    signal_buffer_free(spk_pub);
    SIGNAL_UNREF(spk);

    int pos = snprintf(out, out_size,
        "<iq type='set' id='%s'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='eu.siacs.conversations.axolotl.bundles:%u'>"
        "<item id='current'><bundle xmlns='eu.siacs.conversations.axolotl'>"
        "<signedPreKeyPublic signedPreKeyId='%d'>%s</signedPreKeyPublic>"
        "<signedPreKeySignature>%s</signedPreKeySignature>"
        "<identityKey>%s</identityKey>"
        "<prekeys>",
        iq_id, ctx->device_id, OMEMO_SIGNED_PREKEY_ID, spk_b64, sig_b64, id_b64);

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(ctx->db, "SELECT id, record FROM prekeys ORDER BY id LIMIT 25", -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW && (size_t)pos + 256 < out_size) {
            uint32_t pk_id = (uint32_t)sqlite3_column_int(stmt, 0);
            session_pre_key *pk = NULL;
            if (session_pre_key_deserialize(&pk, sqlite3_column_blob(stmt, 1), (size_t)sqlite3_column_bytes(stmt, 1), ctx->signal_ctx) == SG_SUCCESS) {
                signal_buffer *pk_pub = NULL;
                ec_public_key_serialize(&pk_pub, ec_key_pair_get_public(session_pre_key_get_key_pair(pk)));
                char pk_b64[256];
                base64_encode_buf(signal_buffer_data(pk_pub), signal_buffer_len(pk_pub), pk_b64, sizeof(pk_b64));
                pos += snprintf(out + pos, out_size - (size_t)pos,
                    "<preKeyPublic preKeyId='%u'>%s</preKeyPublic>", pk_id, pk_b64);
                signal_buffer_free(pk_pub);
                SIGNAL_UNREF(pk);
            }
        }
        sqlite3_finalize(stmt);
    }

    pos += snprintf(out + pos, out_size - (size_t)pos,
        "</prekeys></bundle></item></publish>"
        "<publish-options><x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field var='pubsub#access_model'><value>open</value></field>"
        "</x></publish-options></pubsub></iq>");
    return pos;
}

int omemo_build_devicelist_iq(const OmemoContext *ctx, const char *iq_id, const uint32_t *existing_ids, int existing_count, char *out, size_t out_size) {
    int pos = snprintf(out, out_size,
        "<iq type='set' id='%s'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='eu.siacs.conversations.axolotl.devicelist'>"
        "<item id='current'><list xmlns='eu.siacs.conversations.axolotl'>", iq_id);

    bool have_self = false;
    for (int i = 0; i < existing_count && (size_t)pos + 64 < out_size; i++) {
        if (existing_ids[i] == ctx->device_id) have_self = true;
        pos += snprintf(out + pos, out_size - (size_t)pos, "<device id='%u'/>", existing_ids[i]);
    }
    if (!have_self && (size_t)pos + 64 < out_size) {
        pos += snprintf(out + pos, out_size - (size_t)pos, "<device id='%u'/>", ctx->device_id);
    }

    pos += snprintf(out + pos, out_size - (size_t)pos,
        "</list></item></publish>"
        "<publish-options><x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field var='pubsub#access_model'><value>open</value></field>"
        "</x></publish-options></pubsub></iq>");
    return pos;
}

bool omemo_decrypt_message(
    OmemoContext *ctx,
    const char *sender_bare_jid,
    uint32_t sender_device_id,
    const char *key_base64,
    bool is_prekey,
    const char *iv_base64,
    const char *payload_base64,
    char *output_plaintext,
    size_t output_size
) {
    if (!ctx || !sender_bare_jid || !key_base64 || !iv_base64 || !payload_base64) return false;

    uint8_t key_bytes[4096], iv_bytes[64], payload_bytes[16384];
    int key_len = base64_decode_buf(key_base64, key_bytes, sizeof(key_bytes));
    int iv_len = base64_decode_buf(iv_base64, iv_bytes, sizeof(iv_bytes));
    int payload_len = base64_decode_buf(payload_base64, payload_bytes, sizeof(payload_bytes));
    if (key_len <= 0 || iv_len <= 0 || payload_len <= 0) return false;

    signal_protocol_address addr = {
        .name = sender_bare_jid,
        .name_len = strlen(sender_bare_jid),
        .device_id = (int32_t)sender_device_id
    };

    session_cipher *cipher = NULL;
    if (session_cipher_create(&cipher, ctx->store_ctx, &addr, ctx->signal_ctx) != SG_SUCCESS) {
        return false;
    }

    signal_buffer *decrypted_key = NULL;
    int rc = SG_ERR_UNKNOWN;
    if (is_prekey) {
        pre_key_signal_message *pk_msg = NULL;
        if (pre_key_signal_message_deserialize(&pk_msg, key_bytes, (size_t)key_len, ctx->signal_ctx) == SG_SUCCESS) {
            rc = session_cipher_decrypt_pre_key_signal_message(cipher, pk_msg, NULL, &decrypted_key);
            SIGNAL_UNREF(pk_msg);
        }
    } else {
        signal_message *sig_msg = NULL;
        if (signal_message_deserialize(&sig_msg, key_bytes, (size_t)key_len, ctx->signal_ctx) == SG_SUCCESS) {
            rc = session_cipher_decrypt_signal_message(cipher, sig_msg, NULL, &decrypted_key);
            SIGNAL_UNREF(sig_msg);
        }
    }
    session_cipher_free(cipher);

    if (rc != SG_SUCCESS || !decrypted_key) {
        fprintf(stderr, "xmpp omemo signal decrypt failed from %s:%u (rc=%d prekey=%d)\n",
                sender_bare_jid, sender_device_id, rc, is_prekey ? 1 : 0);
        return false;
    }

    size_t dk_len = signal_buffer_len(decrypted_key);
    const uint8_t *dk = signal_buffer_data(decrypted_key);
    if (dk_len < 32) {
        signal_buffer_free(decrypted_key);
        return false;
    }

    const uint8_t *aes_key = dk;
    const uint8_t *gcm_tag = dk + 16;

    EVP_CIPHER_CTX *evp = EVP_CIPHER_CTX_new();
    if (!evp) {
        signal_buffer_free(decrypted_key);
        return false;
    }

    int out_len1 = 0, out_len2 = 0;
    uint8_t plain[16384];
    int ok = EVP_DecryptInit_ex(evp, EVP_aes_128_gcm(), NULL, NULL, NULL);
    if (ok == 1) ok = EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_IVLEN, iv_len, NULL);
    if (ok == 1) ok = EVP_DecryptInit_ex(evp, NULL, NULL, aes_key, iv_bytes);
    if (ok == 1) ok = EVP_DecryptUpdate(evp, plain, &out_len1, payload_bytes, payload_len);
    if (ok == 1) ok = EVP_CIPHER_CTX_ctrl(evp, EVP_CTRL_GCM_SET_TAG, 16, (void *)gcm_tag);
    if (ok == 1) ok = EVP_DecryptFinal_ex(evp, plain + out_len1, &out_len2);

    EVP_CIPHER_CTX_free(evp);
    signal_buffer_free(decrypted_key);

    if (ok != 1) {
        fprintf(stderr, "xmpp omemo aes-gcm decrypt failed from %s:%u\n", sender_bare_jid, sender_device_id);
        return false;
    }

    size_t total = (size_t)(out_len1 + out_len2);
    if (total >= output_size) total = output_size - 1;
    memcpy(output_plaintext, plain, total);
    output_plaintext[total] = '\0';
    return true;
}
