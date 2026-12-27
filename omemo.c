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
    sqlite3 *database;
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
    EVP_MAC_CTX *mac_context;
} HmacState;

static int crypto_hmac_init(void **hmac_context, const uint8_t *key, size_t key_length, void *user_data) {
    (void)user_data;
    HmacState *state = calloc(1, sizeof(*state));
    if (!state) return SG_ERR_NOMEM;
    state->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!state->mac) {
        free(state);
        return SG_ERR_UNKNOWN;
    }
    state->mac_context = EVP_MAC_CTX_new(state->mac);
    if (!state->mac_context) {
        EVP_MAC_free(state->mac);
        free(state);
        return SG_ERR_UNKNOWN;
    }
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_end()
    };
    if (EVP_MAC_init(state->mac_context, key, key_length, params) != 1) {
        EVP_MAC_CTX_free(state->mac_context);
        EVP_MAC_free(state->mac);
        free(state);
        return SG_ERR_UNKNOWN;
    }
    *hmac_context = state;
    return SG_SUCCESS;
}

static int crypto_hmac_update(void *hmac_context, const uint8_t *data, size_t data_length, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    return EVP_MAC_update(state->mac_context, data, data_length) == 1 ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int crypto_hmac_final(void *hmac_context, signal_buffer **output, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    uint8_t digest[32];
    size_t digest_length = 0;
    if (EVP_MAC_final(state->mac_context, digest, &digest_length, sizeof(digest)) != 1) {
        return SG_ERR_UNKNOWN;
    }
    *output = signal_buffer_create(digest, digest_length);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static void crypto_hmac_cleanup(void *hmac_context, void *user_data) {
    (void)user_data;
    HmacState *state = (HmacState *)hmac_context;
    if (state) {
        if (state->mac_context) EVP_MAC_CTX_free(state->mac_context);
        if (state->mac) EVP_MAC_free(state->mac);
        free(state);
    }
}

static int crypto_sha512_init(void **digest_context, void *user_data) {
    (void)user_data;
    EVP_MD_CTX *md_context = EVP_MD_CTX_new();
    if (!md_context) return SG_ERR_NOMEM;
    if (EVP_DigestInit_ex(md_context, EVP_sha512(), NULL) != 1) {
        EVP_MD_CTX_free(md_context);
        return SG_ERR_UNKNOWN;
    }
    *digest_context = md_context;
    return SG_SUCCESS;
}

static int crypto_sha512_update(void *digest_context, const uint8_t *data, size_t data_length, void *user_data) {
    (void)user_data;
    return EVP_DigestUpdate((EVP_MD_CTX *)digest_context, data, data_length) == 1 ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int crypto_sha512_final(void *digest_context, signal_buffer **output, void *user_data) {
    (void)user_data;
    uint8_t digest[64];
    unsigned int digest_length = 0;
    if (EVP_DigestFinal_ex((EVP_MD_CTX *)digest_context, digest, &digest_length) != 1) {
        return SG_ERR_UNKNOWN;
    }
    *output = signal_buffer_create(digest, digest_length);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static void crypto_sha512_cleanup(void *digest_context, void *user_data) {
    (void)user_data;
    if (digest_context) EVP_MD_CTX_free((EVP_MD_CTX *)digest_context);
}

static const EVP_CIPHER *pick_cipher(int cipher, size_t key_length) {
    if (cipher == SG_CIPHER_AES_CBC_PKCS5) {
        if (key_length == 16) return EVP_aes_128_cbc();
        if (key_length == 24) return EVP_aes_192_cbc();
        if (key_length == 32) return EVP_aes_256_cbc();
    } else if (cipher == SG_CIPHER_AES_CTR_NOPADDING) {
        if (key_length == 16) return EVP_aes_128_ctr();
        if (key_length == 24) return EVP_aes_192_ctr();
        if (key_length == 32) return EVP_aes_256_ctr();
    }
    return NULL;
}

static int crypto_crypt(
    bool do_encrypt,
    signal_buffer **output,
    int cipher,
    const uint8_t *key, size_t key_length,
    const uint8_t *iv, size_t iv_length,
    const uint8_t *input, size_t input_length
) {
    (void)iv_length;
    const EVP_CIPHER *evp_cipher = pick_cipher(cipher, key_length);
    if (!evp_cipher) return SG_ERR_UNKNOWN;

    EVP_CIPHER_CTX *cipher_context = EVP_CIPHER_CTX_new();
    if (!cipher_context) return SG_ERR_NOMEM;

    int status = do_encrypt
        ? EVP_EncryptInit_ex(cipher_context, evp_cipher, NULL, key, iv)
        : EVP_DecryptInit_ex(cipher_context, evp_cipher, NULL, key, iv);
    if (status != 1) {
        EVP_CIPHER_CTX_free(cipher_context);
        return SG_ERR_UNKNOWN;
    }

    if (cipher == SG_CIPHER_AES_CTR_NOPADDING) {
        EVP_CIPHER_CTX_set_padding(cipher_context, 0);
    }

    size_t output_capacity = input_length + 32;
    uint8_t *output_buffer = malloc(output_capacity);
    if (!output_buffer) {
        EVP_CIPHER_CTX_free(cipher_context);
        return SG_ERR_NOMEM;
    }

    int update_length = 0;
    int final_length = 0;
    status = do_encrypt
        ? EVP_EncryptUpdate(cipher_context, output_buffer, &update_length, input, (int)input_length)
        : EVP_DecryptUpdate(cipher_context, output_buffer, &update_length, input, (int)input_length);
    if (status == 1) {
        status = do_encrypt
            ? EVP_EncryptFinal_ex(cipher_context, output_buffer + update_length, &final_length)
            : EVP_DecryptFinal_ex(cipher_context, output_buffer + update_length, &final_length);
    }
    EVP_CIPHER_CTX_free(cipher_context);

    if (status != 1) {
        free(output_buffer);
        return SG_ERR_UNKNOWN;
    }
    *output = signal_buffer_create(output_buffer, (size_t)(update_length + final_length));
    free(output_buffer);
    return *output ? SG_SUCCESS : SG_ERR_NOMEM;
}

static int crypto_encrypt(
    signal_buffer **output, int cipher,
    const uint8_t *key, size_t key_length,
    const uint8_t *iv, size_t iv_length,
    const uint8_t *plaintext, size_t plaintext_length,
    void *user_data
) {
    (void)user_data;
    return crypto_crypt(true, output, cipher, key, key_length, iv, iv_length, plaintext, plaintext_length);
}

static int crypto_decrypt(
    signal_buffer **output, int cipher,
    const uint8_t *key, size_t key_length,
    const uint8_t *iv, size_t iv_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    void *user_data
) {
    (void)user_data;
    return crypto_crypt(false, output, cipher, key, key_length, iv, iv_length, ciphertext, ciphertext_length);
}

static int store_load_session(
    signal_buffer **record,
    signal_buffer **user_record,
    const signal_protocol_address *address,
    void *user_data
) {
    (void)user_record;
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT record FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_text(statement, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(statement, 2, address->device_id);
    int result = 0;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(statement, 0);
        int blob_length = sqlite3_column_bytes(statement, 0);
        *record = signal_buffer_create(blob, (size_t)blob_length);
        result = 1;
    }
    sqlite3_finalize(statement);
    return result;
}

static int store_get_sub_device_sessions(
    signal_int_list **sessions,
    const char *name,
    size_t name_length,
    void *user_data
) {
    OmemoContext *context = (OmemoContext *)user_data;
    signal_int_list *device_list = signal_int_list_alloc();
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT device_id FROM sessions WHERE name = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) == SQLITE_OK) {
        sqlite3_bind_text(statement, 1, name, (int)name_length, SQLITE_STATIC);
        while (sqlite3_step(statement) == SQLITE_ROW) {
            signal_int_list_push_back(device_list, sqlite3_column_int(statement, 0));
        }
        sqlite3_finalize(statement);
    }
    *sessions = device_list;
    return (int)signal_int_list_size(device_list);
}

static int store_session(
    const signal_protocol_address *address,
    uint8_t *record,
    size_t record_length,
    uint8_t *user_record,
    size_t user_record_length,
    void *user_data
) {
    (void)user_record;
    (void)user_record_length;
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "INSERT OR REPLACE INTO sessions (name, device_id, record) VALUES (?, ?, ?)";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_text(statement, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(statement, 2, address->device_id);
    sqlite3_bind_blob(statement, 3, record, (int)record_length, SQLITE_STATIC);
    int step_result = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return step_result == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int store_contains_session(const signal_protocol_address *address, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT 1 FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(statement, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(statement, 2, address->device_id);
    int exists = (sqlite3_step(statement) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(statement);
    return exists;
}

static int store_delete_session(const signal_protocol_address *address, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "DELETE FROM sessions WHERE name = ? AND device_id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(statement, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(statement, 2, address->device_id);
    sqlite3_step(statement);
    int deleted_count = sqlite3_changes(context->database);
    sqlite3_finalize(statement);
    return deleted_count;
}

static int store_delete_all_sessions(const char *name, size_t name_length, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "DELETE FROM sessions WHERE name = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(statement, 1, name, (int)name_length, SQLITE_STATIC);
    sqlite3_step(statement);
    int deleted_count = sqlite3_changes(context->database);
    sqlite3_finalize(statement);
    return deleted_count;
}

static int prekey_load(signal_buffer **record, uint32_t prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT record FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_INVALID_KEY_ID;
    }
    sqlite3_bind_int(statement, 1, (int)prekey_id);
    int result = SG_ERR_INVALID_KEY_ID;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(statement, 0);
        int blob_length = sqlite3_column_bytes(statement, 0);
        *record = signal_buffer_create(blob, (size_t)blob_length);
        result = SG_SUCCESS;
    }
    sqlite3_finalize(statement);
    return result;
}

static int prekey_store(uint32_t prekey_id, uint8_t *record, size_t record_length, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "INSERT OR REPLACE INTO prekeys (id, record) VALUES (?, ?)";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_int(statement, 1, (int)prekey_id);
    sqlite3_bind_blob(statement, 2, record, (int)record_length, SQLITE_STATIC);
    int step_result = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return step_result == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int prekey_contains(uint32_t prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT 1 FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(statement, 1, (int)prekey_id);
    int exists = (sqlite3_step(statement) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(statement);
    return exists;
}

static int prekey_remove(uint32_t prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "DELETE FROM prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_int(statement, 1, (int)prekey_id);
    sqlite3_step(statement);
    sqlite3_finalize(statement);
    return SG_SUCCESS;
}

static int signed_prekey_load(signal_buffer **record, uint32_t signed_prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT record FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_INVALID_KEY_ID;
    }
    sqlite3_bind_int(statement, 1, (int)signed_prekey_id);
    int result = SG_ERR_INVALID_KEY_ID;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(statement, 0);
        int blob_length = sqlite3_column_bytes(statement, 0);
        *record = signal_buffer_create(blob, (size_t)blob_length);
        result = SG_SUCCESS;
    }
    sqlite3_finalize(statement);
    return result;
}

static int signed_prekey_store(uint32_t signed_prekey_id, uint8_t *record, size_t record_length, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "INSERT OR REPLACE INTO signed_prekeys (id, record) VALUES (?, ?)";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_int(statement, 1, (int)signed_prekey_id);
    sqlite3_bind_blob(statement, 2, record, (int)record_length, SQLITE_STATIC);
    int step_result = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return step_result == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int signed_prekey_contains(uint32_t signed_prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT 1 FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_int(statement, 1, (int)signed_prekey_id);
    int exists = (sqlite3_step(statement) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(statement);
    return exists;
}

static int signed_prekey_remove(uint32_t signed_prekey_id, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "DELETE FROM signed_prekeys WHERE id = ?";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_int(statement, 1, (int)signed_prekey_id);
    sqlite3_step(statement);
    sqlite3_finalize(statement);
    return SG_SUCCESS;
}

static int identity_get_key_pair(signal_buffer **public_data, signal_buffer **private_data, void *user_data) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "SELECT identity_public, identity_private FROM meta WHERE id = 1";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    int result = SG_ERR_UNKNOWN;
    if (sqlite3_step(statement) == SQLITE_ROW) {
        *public_data = signal_buffer_create(
            sqlite3_column_blob(statement, 0),
            (size_t)sqlite3_column_bytes(statement, 0)
        );
        *private_data = signal_buffer_create(
            sqlite3_column_blob(statement, 1),
            (size_t)sqlite3_column_bytes(statement, 1)
        );
        result = SG_SUCCESS;
    }
    sqlite3_finalize(statement);
    return result;
}

static int identity_get_local_registration_id(void *user_data, uint32_t *registration_id) {
    OmemoContext *context = (OmemoContext *)user_data;
    *registration_id = context->registration_id;
    return SG_SUCCESS;
}

static int identity_save(
    const signal_protocol_address *address,
    uint8_t *key_data,
    size_t key_length,
    void *user_data
) {
    OmemoContext *context = (OmemoContext *)user_data;
    sqlite3_stmt *statement = NULL;
    const char *sql = "INSERT OR REPLACE INTO identities (name, device_id, key_data) VALUES (?, ?, ?)";
    if (sqlite3_prepare_v2(context->database, sql, -1, &statement, NULL) != SQLITE_OK) {
        return SG_ERR_UNKNOWN;
    }
    sqlite3_bind_text(statement, 1, address->name, (int)address->name_len, SQLITE_STATIC);
    sqlite3_bind_int(statement, 2, address->device_id);
    sqlite3_bind_blob(statement, 3, key_data, (int)key_length, SQLITE_STATIC);
    int step_result = sqlite3_step(statement);
    sqlite3_finalize(statement);
    return step_result == SQLITE_DONE ? SG_SUCCESS : SG_ERR_UNKNOWN;
}

static int identity_is_trusted(
    const signal_protocol_address *address,
    uint8_t *key_data,
    size_t key_length,
    void *user_data
) {
    (void)address;
    (void)key_data;
    (void)key_length;
    (void)user_data;
    return 1;
}

static int base64_encode_buffer(const uint8_t *input, size_t input_length, char *output, size_t output_size) {
    if (output_size < ((input_length + 2) / 3) * 4 + 1) return -1;
    return EVP_EncodeBlock((unsigned char *)output, input, (int)input_length);
}

static int base64_decode_buffer(const char *input, uint8_t *output, size_t output_size) {
    size_t input_length = strlen(input);
    if (input_length == 0) return 0;
    char *cleaned = malloc(input_length + 1);
    if (!cleaned) return -1;
    size_t cleaned_length = 0;
    for (size_t char_index = 0; char_index < input_length; char_index++) {
        char current = input[char_index];
        if (current != '\n' && current != '\r' && current != ' ' && current != '\t') {
            cleaned[cleaned_length++] = current;
        }
    }
    cleaned[cleaned_length] = '\0';
    if (output_size < (cleaned_length / 4) * 3 + 4) {
        free(cleaned);
        return -1;
    }
    int decoded_length = EVP_DecodeBlock(output, (const unsigned char *)cleaned, (int)cleaned_length);
    if (decoded_length >= 0) {
        if (cleaned_length >= 1 && cleaned[cleaned_length - 1] == '=') decoded_length--;
        if (cleaned_length >= 2 && cleaned[cleaned_length - 2] == '=') decoded_length--;
    }
    free(cleaned);
    return decoded_length;
}

static bool init_database(OmemoContext *context) {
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
    if (sqlite3_exec(context->database, schema, NULL, NULL, NULL) != SQLITE_OK) return false;

    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(context->database, "SELECT device_id, registration_id FROM meta WHERE id = 1", -1, &statement, NULL) == SQLITE_OK) {
        if (sqlite3_step(statement) == SQLITE_ROW) {
            context->device_id = (uint32_t)sqlite3_column_int(statement, 0);
            context->registration_id = (uint32_t)sqlite3_column_int(statement, 1);
            sqlite3_finalize(statement);
            return true;
        }
        sqlite3_finalize(statement);
    }

    uint32_t device_id = 0;
    RAND_bytes((unsigned char *)&device_id, sizeof(device_id));
    device_id = (device_id & 0x7FFFFFFFu) | 1u;

    uint32_t registration_id = 0;
    signal_protocol_key_helper_generate_registration_id(&registration_id, 0, context->signal_ctx);

    ratchet_identity_key_pair *identity_pair = NULL;
    if (signal_protocol_key_helper_generate_identity_key_pair(&identity_pair, context->signal_ctx) != SG_SUCCESS) {
        return false;
    }

    signal_buffer *public_buffer = NULL;
    signal_buffer *private_buffer = NULL;
    ec_public_key_serialize(&public_buffer, ratchet_identity_key_pair_get_public(identity_pair));
    ec_private_key_serialize(&private_buffer, ratchet_identity_key_pair_get_private(identity_pair));

    if (sqlite3_prepare_v2(
            context->database,
            "INSERT INTO meta (id, device_id, registration_id, identity_public, identity_private) VALUES (1, ?, ?, ?, ?)",
            -1, &statement, NULL) != SQLITE_OK) {
        signal_buffer_free(public_buffer);
        signal_buffer_free(private_buffer);
        SIGNAL_UNREF(identity_pair);
        return false;
    }
    sqlite3_bind_int(statement, 1, (int)device_id);
    sqlite3_bind_int(statement, 2, (int)registration_id);
    sqlite3_bind_blob(statement, 3, signal_buffer_data(public_buffer), (int)signal_buffer_len(public_buffer), SQLITE_STATIC);
    sqlite3_bind_blob(statement, 4, signal_buffer_data(private_buffer), (int)signal_buffer_len(private_buffer), SQLITE_STATIC);
    sqlite3_step(statement);
    sqlite3_finalize(statement);
    signal_buffer_free(public_buffer);
    signal_buffer_free(private_buffer);

    context->device_id = device_id;
    context->registration_id = registration_id;

    session_signed_pre_key *signed_prekey = NULL;
    uint64_t timestamp = (uint64_t)time(NULL) * 1000ULL;
    if (signal_protocol_key_helper_generate_signed_pre_key(
            &signed_prekey, identity_pair, OMEMO_SIGNED_PREKEY_ID, timestamp, context->signal_ctx) == SG_SUCCESS) {
        signal_buffer *signed_prekey_buffer = NULL;
        session_signed_pre_key_serialize(&signed_prekey_buffer, signed_prekey);
        signed_prekey_store(
            OMEMO_SIGNED_PREKEY_ID,
            signal_buffer_data(signed_prekey_buffer),
            signal_buffer_len(signed_prekey_buffer),
            context
        );
        signal_buffer_free(signed_prekey_buffer);
        SIGNAL_UNREF(signed_prekey);
    }

    signal_protocol_key_helper_pre_key_list_node *prekeys = NULL;
    if (signal_protocol_key_helper_generate_pre_keys(&prekeys, 1, OMEMO_PREKEY_COUNT, context->signal_ctx) == SG_SUCCESS) {
        for (signal_protocol_key_helper_pre_key_list_node *node = prekeys;
             node != NULL;
             node = signal_protocol_key_helper_key_list_next(node)) {
            session_pre_key *prekey = signal_protocol_key_helper_key_list_element(node);
            signal_buffer *prekey_buffer = NULL;
            session_pre_key_serialize(&prekey_buffer, prekey);
            prekey_store(
                session_pre_key_get_id(prekey),
                signal_buffer_data(prekey_buffer),
                signal_buffer_len(prekey_buffer),
                context
            );
            signal_buffer_free(prekey_buffer);
        }
        signal_protocol_key_helper_key_list_free(prekeys);
    }

    SIGNAL_UNREF(identity_pair);
    return true;
}

OmemoContext *omemo_create(const char *database_path) {
    OmemoContext *context = calloc(1, sizeof(*context));
    if (!context) return NULL;

    if (sqlite3_open(database_path, &context->database) != SQLITE_OK) {
        free(context);
        return NULL;
    }

    if (signal_context_create(&context->signal_ctx, context) != SG_SUCCESS) {
        sqlite3_close(context->database);
        free(context);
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
        .user_data = context
    };
    signal_context_set_crypto_provider(context->signal_ctx, &provider);

    if (signal_protocol_store_context_create(&context->store_ctx, context->signal_ctx) != SG_SUCCESS) {
        signal_context_destroy(context->signal_ctx);
        sqlite3_close(context->database);
        free(context);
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
        .user_data = context
    };
    signal_protocol_pre_key_store pre_key_store = {
        .load_pre_key = prekey_load,
        .store_pre_key = prekey_store,
        .contains_pre_key = prekey_contains,
        .remove_pre_key = prekey_remove,
        .destroy_func = NULL,
        .user_data = context
    };
    signal_protocol_signed_pre_key_store signed_pre_key_store = {
        .load_signed_pre_key = signed_prekey_load,
        .store_signed_pre_key = signed_prekey_store,
        .contains_signed_pre_key = signed_prekey_contains,
        .remove_signed_pre_key = signed_prekey_remove,
        .destroy_func = NULL,
        .user_data = context
    };
    signal_protocol_identity_key_store identity_store = {
        .get_identity_key_pair = identity_get_key_pair,
        .get_local_registration_id = identity_get_local_registration_id,
        .save_identity = identity_save,
        .is_trusted_identity = identity_is_trusted,
        .destroy_func = NULL,
        .user_data = context
    };

    signal_protocol_store_context_set_session_store(context->store_ctx, &session_store);
    signal_protocol_store_context_set_pre_key_store(context->store_ctx, &pre_key_store);
    signal_protocol_store_context_set_signed_pre_key_store(context->store_ctx, &signed_pre_key_store);
    signal_protocol_store_context_set_identity_key_store(context->store_ctx, &identity_store);

    if (!init_database(context)) {
        omemo_destroy(context);
        return NULL;
    }

    fprintf(stderr, "xmpp omemo initialized device_id=%u\n", context->device_id);
    return context;
}

void omemo_destroy(OmemoContext *context) {
    if (!context) return;
    if (context->store_ctx) signal_protocol_store_context_destroy(context->store_ctx);
    if (context->signal_ctx) signal_context_destroy(context->signal_ctx);
    if (context->database) sqlite3_close(context->database);
    free(context);
}

uint32_t omemo_get_device_id(const OmemoContext *context) {
    return context ? context->device_id : 0;
}

int omemo_build_bundle_iq(const OmemoContext *context, const char *iq_id, char *output_xml, size_t output_size) {
    signal_buffer *identity_public = NULL;
    signal_buffer *identity_private = NULL;
    if (identity_get_key_pair(&identity_public, &identity_private, (void *)context) != SG_SUCCESS) {
        return -1;
    }
    signal_buffer_free(identity_private);

    signal_buffer *signed_prekey_record = NULL;
    if (signed_prekey_load(&signed_prekey_record, OMEMO_SIGNED_PREKEY_ID, (void *)context) != SG_SUCCESS) {
        signal_buffer_free(identity_public);
        return -1;
    }
    session_signed_pre_key *signed_prekey = NULL;
    session_signed_pre_key_deserialize(
        &signed_prekey,
        signal_buffer_data(signed_prekey_record),
        signal_buffer_len(signed_prekey_record),
        context->signal_ctx
    );
    signal_buffer_free(signed_prekey_record);

    signal_buffer *signed_prekey_public = NULL;
    ec_public_key_serialize(
        &signed_prekey_public,
        ec_key_pair_get_public(session_signed_pre_key_get_key_pair(signed_prekey))
    );

    char identity_base64[256];
    char signed_prekey_base64[256];
    char signature_base64[256];
    base64_encode_buffer(
        signal_buffer_data(identity_public), signal_buffer_len(identity_public),
        identity_base64, sizeof(identity_base64)
    );
    base64_encode_buffer(
        signal_buffer_data(signed_prekey_public), signal_buffer_len(signed_prekey_public),
        signed_prekey_base64, sizeof(signed_prekey_base64)
    );
    base64_encode_buffer(
        session_signed_pre_key_get_signature(signed_prekey),
        session_signed_pre_key_get_signature_len(signed_prekey),
        signature_base64, sizeof(signature_base64)
    );

    signal_buffer_free(identity_public);
    signal_buffer_free(signed_prekey_public);
    SIGNAL_UNREF(signed_prekey);

    int position = snprintf(output_xml, output_size,
        "<iq type='set' id='%s'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='eu.siacs.conversations.axolotl.bundles:%u'>"
        "<item id='current'><bundle xmlns='eu.siacs.conversations.axolotl'>"
        "<signedPreKeyPublic signedPreKeyId='%d'>%s</signedPreKeyPublic>"
        "<signedPreKeySignature>%s</signedPreKeySignature>"
        "<identityKey>%s</identityKey>"
        "<prekeys>",
        iq_id, context->device_id, OMEMO_SIGNED_PREKEY_ID,
        signed_prekey_base64, signature_base64, identity_base64);

    sqlite3_stmt *statement = NULL;
    if (sqlite3_prepare_v2(context->database, "SELECT id, record FROM prekeys ORDER BY id LIMIT 25", -1, &statement, NULL) == SQLITE_OK) {
        while (sqlite3_step(statement) == SQLITE_ROW && (size_t)position + 256 < output_size) {
            uint32_t prekey_id = (uint32_t)sqlite3_column_int(statement, 0);
            session_pre_key *prekey = NULL;
            if (session_pre_key_deserialize(
                    &prekey,
                    sqlite3_column_blob(statement, 1),
                    (size_t)sqlite3_column_bytes(statement, 1),
                    context->signal_ctx) == SG_SUCCESS) {
                signal_buffer *prekey_public = NULL;
                ec_public_key_serialize(
                    &prekey_public,
                    ec_key_pair_get_public(session_pre_key_get_key_pair(prekey))
                );
                char prekey_base64[256];
                base64_encode_buffer(
                    signal_buffer_data(prekey_public), signal_buffer_len(prekey_public),
                    prekey_base64, sizeof(prekey_base64)
                );
                position += snprintf(output_xml + position, output_size - (size_t)position,
                    "<preKeyPublic preKeyId='%u'>%s</preKeyPublic>", prekey_id, prekey_base64);
                signal_buffer_free(prekey_public);
                SIGNAL_UNREF(prekey);
            }
        }
        sqlite3_finalize(statement);
    }

    position += snprintf(output_xml + position, output_size - (size_t)position,
        "</prekeys></bundle></item></publish>"
        "<publish-options><x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field var='pubsub#access_model'><value>open</value></field>"
        "</x></publish-options></pubsub></iq>");
    return position;
}

int omemo_build_devicelist_iq(
    const OmemoContext *context,
    const char *iq_id,
    const uint32_t *existing_ids,
    int existing_count,
    char *output_xml,
    size_t output_size
) {
    int position = snprintf(output_xml, output_size,
        "<iq type='set' id='%s'><pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<publish node='eu.siacs.conversations.axolotl.devicelist'>"
        "<item id='current'><list xmlns='eu.siacs.conversations.axolotl'>", iq_id);

    bool have_self = false;
    for (int device_index = 0; device_index < existing_count && (size_t)position + 64 < output_size; device_index++) {
        if (existing_ids[device_index] == context->device_id) have_self = true;
        position += snprintf(output_xml + position, output_size - (size_t)position,
            "<device id='%u'/>", existing_ids[device_index]);
    }
    if (!have_self && (size_t)position + 64 < output_size) {
        position += snprintf(output_xml + position, output_size - (size_t)position,
            "<device id='%u'/>", context->device_id);
    }

    position += snprintf(output_xml + position, output_size - (size_t)position,
        "</list></item></publish>"
        "<publish-options><x xmlns='jabber:x:data' type='submit'>"
        "<field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>"
        "<field var='pubsub#access_model'><value>open</value></field>"
        "</x></publish-options></pubsub></iq>");
    return position;
}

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
) {
    if (!context || !sender_bare_jid || !key_base64 || !iv_base64 || !payload_base64) {
        return false;
    }

    uint8_t key_bytes[4096];
    uint8_t iv_bytes[64];
    uint8_t payload_bytes[16384];
    int key_length = base64_decode_buffer(key_base64, key_bytes, sizeof(key_bytes));
    int iv_length = base64_decode_buffer(iv_base64, iv_bytes, sizeof(iv_bytes));
    int payload_length = base64_decode_buffer(payload_base64, payload_bytes, sizeof(payload_bytes));
    if (key_length <= 0 || iv_length <= 0 || payload_length <= 0) {
        return false;
    }

    signal_protocol_address sender_address = {
        .name = sender_bare_jid,
        .name_len = strlen(sender_bare_jid),
        .device_id = (int32_t)sender_device_id
    };

    session_cipher *cipher = NULL;
    if (session_cipher_create(&cipher, context->store_ctx, &sender_address, context->signal_ctx) != SG_SUCCESS) {
        return false;
    }

    signal_buffer *decrypted_key = NULL;
    int decrypt_result = SG_ERR_UNKNOWN;
    if (is_prekey) {
        pre_key_signal_message *prekey_message = NULL;
        if (pre_key_signal_message_deserialize(
                &prekey_message, key_bytes, (size_t)key_length, context->signal_ctx) == SG_SUCCESS) {
            decrypt_result = session_cipher_decrypt_pre_key_signal_message(
                cipher, prekey_message, NULL, &decrypted_key
            );
            SIGNAL_UNREF(prekey_message);
        }
    } else {
        signal_message *signal_msg = NULL;
        if (signal_message_deserialize(
                &signal_msg, key_bytes, (size_t)key_length, context->signal_ctx) == SG_SUCCESS) {
            decrypt_result = session_cipher_decrypt_signal_message(
                cipher, signal_msg, NULL, &decrypted_key
            );
            SIGNAL_UNREF(signal_msg);
        }
    }
    session_cipher_free(cipher);

    if (decrypt_result != SG_SUCCESS || !decrypted_key) {
        fprintf(stderr, "xmpp omemo signal decrypt failed from %s:%u (result=%d prekey=%d)\n",
                sender_bare_jid, sender_device_id, decrypt_result, is_prekey ? 1 : 0);
        return false;
    }

    size_t decrypted_key_length = signal_buffer_len(decrypted_key);
    const uint8_t *decrypted_key_data = signal_buffer_data(decrypted_key);
    if (decrypted_key_length < 32) {
        signal_buffer_free(decrypted_key);
        return false;
    }

    const uint8_t *aes_key = decrypted_key_data;
    const uint8_t *gcm_tag = decrypted_key_data + 16;

    EVP_CIPHER_CTX *cipher_context = EVP_CIPHER_CTX_new();
    if (!cipher_context) {
        signal_buffer_free(decrypted_key);
        return false;
    }

    int update_length = 0;
    int final_length = 0;
    uint8_t plaintext_buffer[16384];
    int status = EVP_DecryptInit_ex(cipher_context, EVP_aes_128_gcm(), NULL, NULL, NULL);
    if (status == 1) status = EVP_CIPHER_CTX_ctrl(cipher_context, EVP_CTRL_GCM_SET_IVLEN, iv_length, NULL);
    if (status == 1) status = EVP_DecryptInit_ex(cipher_context, NULL, NULL, aes_key, iv_bytes);
    if (status == 1) status = EVP_DecryptUpdate(cipher_context, plaintext_buffer, &update_length, payload_bytes, payload_length);
    if (status == 1) status = EVP_CIPHER_CTX_ctrl(cipher_context, EVP_CTRL_GCM_SET_TAG, 16, (void *)gcm_tag);
    if (status == 1) status = EVP_DecryptFinal_ex(cipher_context, plaintext_buffer + update_length, &final_length);

    EVP_CIPHER_CTX_free(cipher_context);
    signal_buffer_free(decrypted_key);

    if (status != 1) {
        fprintf(stderr, "xmpp omemo aes-gcm decrypt failed from %s:%u\n", sender_bare_jid, sender_device_id);
        return false;
    }

    size_t total_length = (size_t)(update_length + final_length);
    if (total_length >= output_size) total_length = output_size - 1;
    memcpy(output_plaintext, plaintext_buffer, total_length);
    output_plaintext[total_length] = '\0';
    return true;
}
