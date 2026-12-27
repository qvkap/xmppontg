#define _POSIX_C_SOURCE 200809L
#include "xmpp.h"
#include "omemo.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <expat.h>
#include <netdb.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    ST_STREAM_INIT = 0,
    ST_STARTTLS_WAIT,
    ST_STREAM_TLS,
    ST_AUTH_SCRAM_FIRST,
    ST_AUTH_SCRAM_FINAL,
    ST_AUTH_PLAIN,
    ST_STREAM_AUTH,
    ST_BIND_WAIT,
    ST_SESSION_WAIT,
    ST_READY
} XmppState;

typedef struct {
    char put_url[2048];
    char get_url[2048];
    char hdr_names[8][64];
    char hdr_vals[8][512];
    int hdr_count;
    bool ready;
    bool error;
    char req_id[64];
} UploadSlot;

struct XmppClient {
    const Config *cfg;
    xmpp_muc_callback cb;
    void *userdata;

    int sock;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    bool use_tls;
    pthread_mutex_t write_mu;

    XmppState state;
    bool has_starttls;
    bool has_scram_sha1;
    bool has_plain;
    bool joined_muc;
    bool disco_items_done;
    char upload_domain[256];
    OmemoContext *omemo;

    char muc_nicks[64][128];
    char muc_jids[64][256];
    int muc_map_count;

    uint32_t pep_devices[32];
    int pep_device_count;

    char scram_nonce[128];
    char scram_bare[512];
    char scram_c_first[512];
    char scram_s_first[1024];
    unsigned char scram_salted[SHA_DIGEST_LENGTH];
    bool scram_sig_ok;

    XML_Parser parser;
    int depth;
    char stanza_name[32];
    char stanza_type[32];
    char stanza_from[512];
    char stanza_id[128];
    bool in_body;
    bool in_oob;
    bool in_oob_url;
    bool in_delay;
    bool in_encrypted;
    bool in_omemo_key;
    bool in_omemo_iv;
    bool in_omemo_payload;
    uint32_t omemo_sid;
    bool omemo_key_match;
    bool omemo_key_is_prekey;
    char omemo_ns[64];
    char omemo_rids[256];
    char omemo_key_buf[4096];
    char omemo_iv_buf[128];
    char omemo_payload_buf[16384];
    bool in_mechanism;
    bool in_challenge;
    bool in_success;
    bool in_failure;
    bool in_jid;
    bool in_put_url;
    bool in_get_url;
    bool in_put_header;
    char put_hdr_name[64];
    char put_hdr_val[512];
    bool is_upload_info_iq;
    char current_disco_jid[256];
    char body_buf[8192];
    char oob_buf[2048];
    char mech_buf[64];
    char b64_buf[4096];
    char jid_buf[512];
    char error_cond[128];

    pthread_mutex_t slot_mu;
    pthread_cond_t slot_cv;
    UploadSlot slot;
    unsigned int iq_seq;

    bool stream_reset;
    bool conn_failed;
    time_t last_ping;
};

static void xml_escape(const char *src, char *dst, size_t dst_size) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 6 < dst_size; i++) {
        switch (src[i]) {
            case '&': memcpy(dst + j, "&amp;", 5); j += 5; break;
            case '<': memcpy(dst + j, "&lt;", 4); j += 4; break;
            case '>': memcpy(dst + j, "&gt;", 4); j += 4; break;
            case '"': memcpy(dst + j, "&quot;", 6); j += 6; break;
            case '\'': memcpy(dst + j, "&apos;", 6); j += 6; break;
            default: dst[j++] = src[i]; break;
        }
    }
    dst[j] = '\0';
}

static void buf_append(char *dst, size_t dst_size, const char *s, int len) {
    size_t cur = strlen(dst);
    if (cur + 1 >= dst_size) return;
    size_t avail = dst_size - cur - 1;
    size_t n = (size_t)len;
    if (n > avail) n = avail;
    memcpy(dst + cur, s, n);
    dst[cur + n] = '\0';
}

static const char *get_attr(const XML_Char **atts, const char *name) {
    for (int i = 0; atts && atts[i]; i += 2) {
        if (strcmp(atts[i], name) == 0) return atts[i + 1];
    }
    return NULL;
}

static int b64_encode(const unsigned char *in, size_t len, char *out, size_t out_size) {
    if (out_size < ((len + 2) / 3) * 4 + 1) return -1;
    return EVP_EncodeBlock((unsigned char *)out, in, (int)len);
}

static int b64_decode(const char *in, unsigned char *out, size_t out_size) {
    size_t len = strlen(in);
    if (out_size < (len / 4) * 3 + 4) return -1;
    int n = EVP_DecodeBlock(out, (const unsigned char *)in, (int)len);
    if (n < 0) return -1;
    if (len >= 1 && in[len - 1] == '=') n--;
    if (len >= 2 && in[len - 2] == '=') n--;
    return n;
}

static bool xmpp_raw_send(XmppClient *c, const char *data) {
    size_t len = strlen(data);
    pthread_mutex_lock(&c->write_mu);
    bool ok = true;
    size_t sent = 0;
    while (sent < len) {
        int n;
        if (c->use_tls && c->ssl) {
            n = SSL_write(c->ssl, data + sent, (int)(len - sent));
        } else if (c->sock >= 0) {
            n = (int)send(c->sock, data + sent, len - sent, 0);
        } else {
            ok = false;
            break;
        }
        if (n <= 0) {
            ok = false;
            break;
        }
        sent += (size_t)n;
    }
    pthread_mutex_unlock(&c->write_mu);
    return ok;
}

static void send_stream_header(XmppClient *c) {
    char buf[512];
    snprintf(buf, sizeof(buf),
             "<?xml version='1.0'?>"
             "<stream:stream to='%s' xmlns='jabber:client' "
             "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
             c->cfg->xmpp_domain);
    xmpp_raw_send(c, buf);
}

static void send_scram_first(XmppClient *c) {
    unsigned char rnd[18];
    RAND_bytes(rnd, sizeof(rnd));
    b64_encode(rnd, sizeof(rnd), c->scram_nonce, sizeof(c->scram_nonce));
    snprintf(c->scram_bare, sizeof(c->scram_bare), "n=%s,r=%s", c->cfg->xmpp_user, c->scram_nonce);
    snprintf(c->scram_c_first, sizeof(c->scram_c_first), "n,,%s", c->scram_bare);

    char b64[1024];
    b64_encode((const unsigned char *)c->scram_c_first, strlen(c->scram_c_first), b64, sizeof(b64));
    char xml[1200];
    snprintf(xml, sizeof(xml),
             "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='SCRAM-SHA-1'>%s</auth>", b64);
    c->state = ST_AUTH_SCRAM_FIRST;
    xmpp_raw_send(c, xml);
}

static void send_plain_auth(XmppClient *c) {
    unsigned char raw[512];
    size_t ulen = strlen(c->cfg->xmpp_user);
    size_t plen = strlen(c->cfg->xmpp_password);
    raw[0] = 0;
    memcpy(raw + 1, c->cfg->xmpp_user, ulen);
    raw[1 + ulen] = 0;
    memcpy(raw + 2 + ulen, c->cfg->xmpp_password, plen);

    char b64[1024];
    b64_encode(raw, 2 + ulen + plen, b64, sizeof(b64));
    char xml[1200];
    snprintf(xml, sizeof(xml),
             "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>", b64);
    c->state = ST_AUTH_PLAIN;
    xmpp_raw_send(c, xml);
}

static void handle_scram_challenge(XmppClient *c, const char *b64_ch) {
    unsigned char ch_raw[1024];
    int n = b64_decode(b64_ch, ch_raw, sizeof(ch_raw) - 1);
    if (n <= 0) {
        c->conn_failed = true;
        return;
    }
    ch_raw[n] = '\0';
    snprintf(c->scram_s_first, sizeof(c->scram_s_first), "%s", (char *)ch_raw);

    char r_val[256] = {0}, s_b64[256] = {0};
    int iter = 0;
    char *copy = strdup(c->scram_s_first);
    for (char *tok = strtok(copy, ","); tok; tok = strtok(NULL, ",")) {
        if (strncmp(tok, "r=", 2) == 0) snprintf(r_val, sizeof(r_val), "%s", tok + 2);
        else if (strncmp(tok, "s=", 2) == 0) snprintf(s_b64, sizeof(s_b64), "%s", tok + 2);
        else if (strncmp(tok, "i=", 2) == 0) iter = atoi(tok + 2);
    }
    free(copy);

    if (!r_val[0] || !s_b64[0] || iter <= 0 ||
        strncmp(r_val, c->scram_nonce, strlen(c->scram_nonce)) != 0) {
        c->conn_failed = true;
        return;
    }

    unsigned char salt[128];
    int salt_len = b64_decode(s_b64, salt, sizeof(salt));
    if (salt_len <= 0) {
        c->conn_failed = true;
        return;
    }

    PKCS5_PBKDF2_HMAC_SHA1(
        c->cfg->xmpp_password, (int)strlen(c->cfg->xmpp_password),
        salt, salt_len, iter,
        SHA_DIGEST_LENGTH, c->scram_salted
    );

    unsigned char client_key[SHA_DIGEST_LENGTH], stored_key[SHA_DIGEST_LENGTH];
    unsigned int out_len = 0;
    HMAC(EVP_sha1(), c->scram_salted, SHA_DIGEST_LENGTH,
         (const unsigned char *)"Client Key", 10, client_key, &out_len);
    SHA1(client_key, SHA_DIGEST_LENGTH, stored_key);

    char c_final_no_proof[512];
    snprintf(c_final_no_proof, sizeof(c_final_no_proof), "c=biws,r=%s", r_val);

    char auth_msg[2048];
    snprintf(auth_msg, sizeof(auth_msg), "%s,%s,%s",
             c->scram_bare, c->scram_s_first, c_final_no_proof);

    unsigned char client_sig[SHA_DIGEST_LENGTH], proof[SHA_DIGEST_LENGTH];
    HMAC(EVP_sha1(), stored_key, SHA_DIGEST_LENGTH,
         (const unsigned char *)auth_msg, strlen(auth_msg), client_sig, &out_len);
    for (int i = 0; i < SHA_DIGEST_LENGTH; i++) proof[i] = client_key[i] ^ client_sig[i];

    char proof_b64[128];
    b64_encode(proof, SHA_DIGEST_LENGTH, proof_b64, sizeof(proof_b64));

    char c_final[768];
    snprintf(c_final, sizeof(c_final), "%s,p=%s", c_final_no_proof, proof_b64);

    char resp_b64[1200];
    b64_encode((const unsigned char *)c_final, strlen(c_final), resp_b64, sizeof(resp_b64));

    char xml[1400];
    snprintf(xml, sizeof(xml),
             "<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>%s</response>", resp_b64);
    c->state = ST_AUTH_SCRAM_FINAL;
    xmpp_raw_send(c, xml);
}

static void join_muc_room(XmppClient *c) {
    char esc_room[384], esc_nick[256], esc_pw[384];
    xml_escape(c->cfg->xmpp_muc_room, esc_room, sizeof(esc_room));
    xml_escape(c->cfg->xmpp_nick, esc_nick, sizeof(esc_nick));

    char xml[1536];
    if (c->cfg->xmpp_muc_password[0]) {
        xml_escape(c->cfg->xmpp_muc_password, esc_pw, sizeof(esc_pw));
        snprintf(xml, sizeof(xml),
                 "<presence to='%s/%s'><x xmlns='http://jabber.org/protocol/muc'>"
                 "<password>%s</password><history maxchars='0'/></x></presence>",
                 esc_room, esc_nick, esc_pw);
    } else {
        snprintf(xml, sizeof(xml),
                 "<presence to='%s/%s'><x xmlns='http://jabber.org/protocol/muc'>"
                 "<history maxchars='0'/></x></presence>",
                 esc_room, esc_nick);
    }
    fprintf(stderr, "xmpp joining %s as %s\n", c->cfg->xmpp_muc_room, c->cfg->xmpp_nick);
    xmpp_raw_send(c, xml);
}

static void muc_map_set(XmppClient *c, const char *nick, const char *full_jid) {
    if (!nick || !nick[0] || !full_jid || !full_jid[0]) return;
    char bare[256];
    snprintf(bare, sizeof(bare), "%s", full_jid);
    char *slash = strchr(bare, '/');
    if (slash) *slash = '\0';
    for (int i = 0; i < c->muc_map_count; i++) {
        if (strcmp(c->muc_nicks[i], nick) == 0) {
            snprintf(c->muc_jids[i], sizeof(c->muc_jids[i]), "%s", bare);
            return;
        }
    }
    if (c->muc_map_count < 64) {
        snprintf(c->muc_nicks[c->muc_map_count], sizeof(c->muc_nicks[0]), "%s", nick);
        snprintf(c->muc_jids[c->muc_map_count], sizeof(c->muc_jids[0]), "%s", bare);
        c->muc_map_count++;
    }
}

static const char *muc_map_get(const XmppClient *c, const char *nick) {
    for (int i = 0; i < c->muc_map_count; i++) {
        if (strcmp(c->muc_nicks[i], nick) == 0) return c->muc_jids[i];
    }
    return NULL;
}

static void publish_omemo_keys(XmppClient *c) {
    if (!c->omemo) return;
    char bundle_xml[24576];
    if (omemo_build_bundle_iq(c->omemo, "omemo_bundle_pub", bundle_xml, sizeof(bundle_xml)) > 0) {
        xmpp_raw_send(c, bundle_xml);
    }
    c->pep_device_count = 0;
    xmpp_raw_send(c,
        "<iq type='get' id='omemo_dl_get'>"
        "<pubsub xmlns='http://jabber.org/protocol/pubsub'>"
        "<items node='eu.siacs.conversations.axolotl.devicelist'/>"
        "</pubsub></iq>");
}

static void discover_upload_service(XmppClient *c) {
    char xml[512];
    snprintf(xml, sizeof(xml),
             "<iq type='get' to='%s' id='disco_items_1'>"
             "<query xmlns='http://jabber.org/protocol/disco#items'/></iq>",
             c->cfg->xmpp_domain);
    xmpp_raw_send(c, xml);
}

static void XMLCALL on_start_elem(void *ud, const XML_Char *name, const XML_Char **atts) {
    XmppClient *c = (XmppClient *)ud;
    c->depth++;

    if (strcmp(name, "stream:stream") == 0) {
        c->has_starttls = false;
        c->has_scram_sha1 = false;
        c->has_plain = false;
        return;
    }

    if (c->depth == 2) {
        snprintf(c->stanza_name, sizeof(c->stanza_name), "%s", name);
        snprintf(c->stanza_type, sizeof(c->stanza_type), "%s", get_attr(atts, "type") ?: "");
        snprintf(c->stanza_from, sizeof(c->stanza_from), "%s", get_attr(atts, "from") ?: "");
        snprintf(c->stanza_id, sizeof(c->stanza_id), "%s", get_attr(atts, "id") ?: "");
        c->body_buf[0] = '\0';
        c->oob_buf[0] = '\0';
        c->b64_buf[0] = '\0';
        c->jid_buf[0] = '\0';
        c->error_cond[0] = '\0';
        c->in_delay = false;
        c->in_encrypted = false;
        c->in_omemo_key = false;
        c->in_omemo_iv = false;
        c->in_omemo_payload = false;
        c->omemo_sid = 0;
        c->omemo_key_match = false;
        c->omemo_key_is_prekey = false;
        c->omemo_ns[0] = '\0';
        c->omemo_rids[0] = '\0';
        c->omemo_key_buf[0] = '\0';
        c->omemo_iv_buf[0] = '\0';
        c->omemo_payload_buf[0] = '\0';
        c->in_challenge = (strcmp(name, "challenge") == 0);
        c->in_success = (strcmp(name, "success") == 0);
        c->in_failure = (strcmp(name, "failure") == 0);
        c->is_upload_info_iq = false;
        if (strcmp(name, "iq") == 0 && strcmp(c->stanza_id, c->slot.req_id) == 0 && c->slot.req_id[0]) {
            c->slot.hdr_count = 0;
            c->slot.put_url[0] = '\0';
            c->slot.get_url[0] = '\0';
        }
        return;
    }

    if (strcmp(c->stanza_name, "stream:features") == 0) {
        if (strcmp(name, "starttls") == 0) c->has_starttls = true;
        else if (strcmp(name, "mechanism") == 0) {
            c->in_mechanism = true;
            c->mech_buf[0] = '\0';
        }
    } else if (strcmp(c->stanza_name, "message") == 0) {
        if (strcmp(name, "body") == 0) c->in_body = true;
        else if (strcmp(name, "delay") == 0) c->in_delay = true;
        else if (strcmp(name, "encrypted") == 0) {
            const char *ns = get_attr(atts, "xmlns");
            if (ns && (strcmp(ns, "eu.siacs.conversations.axolotl") == 0 ||
                       strcmp(ns, "urn:xmpp:omemo:2") == 0)) {
                c->in_encrypted = true;
                snprintf(c->omemo_ns, sizeof(c->omemo_ns), "%s", ns);
            }
        } else if (c->in_encrypted && strcmp(name, "header") == 0) {
            const char *sid = get_attr(atts, "sid");
            if (sid) c->omemo_sid = (uint32_t)strtoul(sid, NULL, 10);
        } else if (c->in_encrypted && strcmp(name, "key") == 0) {
            const char *rid = get_attr(atts, "rid");
            if (rid) {
                if (c->omemo_rids[0]) buf_append(c->omemo_rids, sizeof(c->omemo_rids), ",", 1);
                buf_append(c->omemo_rids, sizeof(c->omemo_rids), rid, (int)strlen(rid));
            }
            if (rid && c->omemo && (uint32_t)strtoul(rid, NULL, 10) == omemo_get_device_id(c->omemo)) {
                c->in_omemo_key = true;
                c->omemo_key_match = true;
                c->omemo_ns[0] = '\0';
        c->omemo_rids[0] = '\0';
        c->omemo_key_buf[0] = '\0';
                const char *pk = get_attr(atts, "prekey");
                c->omemo_key_is_prekey = (pk && (strcmp(pk, "true") == 0 || strcmp(pk, "1") == 0));
            }
        } else if (c->in_encrypted && strcmp(name, "iv") == 0) {
            c->in_omemo_iv = true;
            c->omemo_iv_buf[0] = '\0';
        } else if (c->in_encrypted && strcmp(name, "payload") == 0) {
            c->in_omemo_payload = true;
            c->omemo_payload_buf[0] = '\0';
        } else if (strcmp(name, "x") == 0) {
            const char *ns = get_attr(atts, "xmlns");
            if (ns && strcmp(ns, "jabber:x:oob") == 0) c->in_oob = true;
            if (ns && strcmp(ns, "jabber:x:delay") == 0) c->in_delay = true;
        } else if (c->in_oob && strcmp(name, "url") == 0) {
            c->in_oob_url = true;
        }
    } else if (strcmp(c->stanza_name, "presence") == 0) {
        const char *ns = get_attr(atts, "xmlns");
        if (ns && strcmp(ns, "urn:ietf:params:xml:ns:xmpp-stanzas") == 0) {
            snprintf(c->error_cond, sizeof(c->error_cond), "%s", name);
        }
        if (strcmp(name, "item") == 0) {
            const char *jid = get_attr(atts, "jid");
            const char *slash = strchr(c->stanza_from, '/');
            if (jid && slash) muc_map_set(c, slash + 1, jid);
        }
    } else if (strcmp(c->stanza_name, "iq") == 0) {
        if (strcmp(name, "jid") == 0) c->in_jid = true;
        else if (strcmp(c->stanza_id, "omemo_dl_get") == 0 && strcmp(name, "device") == 0) {
            const char *id_attr = get_attr(atts, "id");
            if (id_attr && c->pep_device_count < 32) {
                c->pep_devices[c->pep_device_count++] = (uint32_t)strtoul(id_attr, NULL, 10);
            }
        }
        else if (strcmp(c->stanza_id, "disco_items_1") == 0 && strcmp(name, "item") == 0) {
            const char *jid = get_attr(atts, "jid");
            if (jid && !c->upload_domain[0]) {
                char q[512];
                snprintf(q, sizeof(q),
                         "<iq type='get' to='%s' id='disco_info_%s'>"
                         "<query xmlns='http://jabber.org/protocol/disco#info'/></iq>",
                         jid, jid);
                xmpp_raw_send(c, q);
            }
        } else if (strncmp(c->stanza_id, "disco_info_", 11) == 0 && strcmp(name, "feature") == 0) {
            const char *var = get_attr(atts, "var");
            if (var && strcmp(var, "urn:xmpp:http:upload:0") == 0) {
                snprintf(c->upload_domain, sizeof(c->upload_domain), "%s", c->stanza_from);
                fprintf(stderr, "xmpp discovered http upload (xep-0363): %s\n", c->upload_domain);
            }
        } else if (strcmp(c->stanza_id, c->slot.req_id) == 0 && c->slot.req_id[0]) {
            if (strcmp(name, "put") == 0) {
                const char *u = get_attr(atts, "url");
                if (u) snprintf(c->slot.put_url, sizeof(c->slot.put_url), "%s", u);
            } else if (strcmp(name, "get") == 0) {
                const char *u = get_attr(atts, "url");
                if (u) snprintf(c->slot.get_url, sizeof(c->slot.get_url), "%s", u);
            } else if (strcmp(name, "header") == 0) {
                c->in_put_header = true;
                snprintf(c->put_hdr_name, sizeof(c->put_hdr_name), "%s", get_attr(atts, "name") ?: "");
                c->put_hdr_val[0] = '\0';
            }
        }
    }
}

static void XMLCALL on_char_data(void *ud, const XML_Char *s, int len) {
    XmppClient *c = (XmppClient *)ud;
    if (c->in_mechanism) buf_append(c->mech_buf, sizeof(c->mech_buf), s, len);
    else if (c->in_challenge || c->in_success) buf_append(c->b64_buf, sizeof(c->b64_buf), s, len);
    else if (c->in_body) buf_append(c->body_buf, sizeof(c->body_buf), s, len);
    else if (c->in_omemo_key) buf_append(c->omemo_key_buf, sizeof(c->omemo_key_buf), s, len);
    else if (c->in_omemo_iv) buf_append(c->omemo_iv_buf, sizeof(c->omemo_iv_buf), s, len);
    else if (c->in_omemo_payload) buf_append(c->omemo_payload_buf, sizeof(c->omemo_payload_buf), s, len);
    else if (c->in_oob_url) buf_append(c->oob_buf, sizeof(c->oob_buf), s, len);
    else if (c->in_jid) buf_append(c->jid_buf, sizeof(c->jid_buf), s, len);
    else if (c->in_put_header) buf_append(c->put_hdr_val, sizeof(c->put_hdr_val), s, len);
}

static void XMLCALL on_end_elem(void *ud, const XML_Char *name) {
    XmppClient *c = (XmppClient *)ud;

    if (strcmp(name, "mechanism") == 0 && c->in_mechanism) {
        c->in_mechanism = false;
        if (strcmp(c->mech_buf, "SCRAM-SHA-1") == 0) c->has_scram_sha1 = true;
        else if (strcmp(c->mech_buf, "PLAIN") == 0) c->has_plain = true;
    } else if (strcmp(name, "body") == 0) c->in_body = false;
    else if (strcmp(name, "key") == 0) c->in_omemo_key = false;
    else if (strcmp(name, "iv") == 0) c->in_omemo_iv = false;
    else if (strcmp(name, "payload") == 0) c->in_omemo_payload = false;
    else if (strcmp(name, "url") == 0) c->in_oob_url = false;
    else if (strcmp(name, "x") == 0) c->in_oob = false;
    else if (strcmp(name, "jid") == 0) c->in_jid = false;
    else if (strcmp(name, "header") == 0 && c->in_put_header) {
        c->in_put_header = false;
        if (c->put_hdr_name[0] && c->slot.hdr_count < 8) {
            snprintf(c->slot.hdr_names[c->slot.hdr_count], 64, "%s", c->put_hdr_name);
            snprintf(c->slot.hdr_vals[c->slot.hdr_count], 512, "%s", c->put_hdr_val);
            c->slot.hdr_count++;
        }
    }

    if (c->depth == 2) {
        if (strcmp(name, "stream:features") == 0) {
            if (c->state == ST_STREAM_INIT && c->has_starttls && !c->use_tls) {
                c->state = ST_STARTTLS_WAIT;
                xmpp_raw_send(c, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
            } else if (c->state == ST_STREAM_TLS || (c->state == ST_STREAM_INIT && !c->has_starttls)) {
                if (c->has_scram_sha1) send_scram_first(c);
                else if (c->has_plain) send_plain_auth(c);
                else {
                    fprintf(stderr, "xmpp no supported sasl mechanism\n");
                    c->conn_failed = true;
                }
            } else if (c->state == ST_STREAM_AUTH) {
                c->state = ST_BIND_WAIT;
                xmpp_raw_send(c,
                    "<iq type='set' id='bind_1'>"
                    "<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></iq>");
            }
        } else if (strcmp(name, "proceed") == 0 && c->state == ST_STARTTLS_WAIT) {
            c->stream_reset = true;
        } else if (strcmp(name, "challenge") == 0 && c->state == ST_AUTH_SCRAM_FIRST) {
            handle_scram_challenge(c, c->b64_buf);
        } else if (strcmp(name, "success") == 0) {
            c->state = ST_STREAM_AUTH;
            c->stream_reset = true;
        } else if (strcmp(name, "failure") == 0) {
            fprintf(stderr, "xmpp sasl auth failure\n");
            c->conn_failed = true;
        } else if (strcmp(name, "iq") == 0) {
            if (strcmp(c->stanza_id, "bind_1") == 0 && strcmp(c->stanza_type, "result") == 0) {
                fprintf(stderr, "xmpp bound jid: %s\n", c->jid_buf);
                c->state = ST_SESSION_WAIT;
                xmpp_raw_send(c,
                    "<iq type='set' id='sess_1'>"
                    "<session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>");
            } else if (strcmp(c->stanza_id, "sess_1") == 0) {
                c->state = ST_READY;
                c->last_ping = time(NULL);
                xmpp_raw_send(c, "<presence/>");
                join_muc_room(c);
                discover_upload_service(c);
                publish_omemo_keys(c);
            } else if (strcmp(c->stanza_id, "omemo_dl_get") == 0 && c->omemo) {
                char dl_xml[4096];
                if (omemo_build_devicelist_iq(c->omemo, "omemo_dl_pub",
                                              c->pep_devices, c->pep_device_count,
                                              dl_xml, sizeof(dl_xml)) > 0) {
                    xmpp_raw_send(c, dl_xml);
                    fprintf(stderr, "xmpp omemo published devicelist (device_id=%u)\n",
                            omemo_get_device_id(c->omemo));
                }
            } else if (strcmp(c->stanza_id, "omemo_bundle_pub") == 0) {
                fprintf(stderr, "xmpp omemo bundle publish: %s\n", c->stanza_type);
            } else if (strcmp(c->stanza_id, "omemo_dl_pub") == 0) {
                fprintf(stderr, "xmpp omemo devicelist publish: %s\n", c->stanza_type);
            } else if (strcmp(c->stanza_type, "get") == 0 && strcmp(c->stanza_id, "") != 0) {

            }
            if (c->slot.req_id[0] && strcmp(c->stanza_id, c->slot.req_id) == 0) {
                pthread_mutex_lock(&c->slot_mu);
                if (strcmp(c->stanza_type, "result") == 0 && c->slot.put_url[0] && c->slot.get_url[0]) {
                    c->slot.ready = true;
                } else {
                    c->slot.error = true;
                }
                pthread_cond_signal(&c->slot_cv);
                pthread_mutex_unlock(&c->slot_mu);
            }
        } else if (strcmp(name, "presence") == 0) {
            if (strcmp(c->stanza_type, "error") == 0) {
                fprintf(stderr, "xmpp presence error from %s: %s\n",
                        c->stanza_from, c->error_cond);
            } else {
                char expected[512];
                snprintf(expected, sizeof(expected), "%s/%s",
                         c->cfg->xmpp_muc_room, c->cfg->xmpp_nick);
                if (!c->joined_muc && strcmp(c->stanza_from, expected) == 0) {
                    c->joined_muc = true;
                    fprintf(stderr, "xmpp joined %s as %s\n",
                            c->cfg->xmpp_muc_room, c->cfg->xmpp_nick);
                }
            }
        } else if (strcmp(name, "message") == 0 && strcmp(c->stanza_type, "groupchat") == 0) {
            char room[256] = {0}, nick[256] = {0};
            const char *slash = strchr(c->stanza_from, '/');
            if (slash) {
                size_t rlen = (size_t)(slash - c->stanza_from);
                if (rlen >= sizeof(room)) rlen = sizeof(room) - 1;
                memcpy(room, c->stanza_from, rlen);
                room[rlen] = '\0';
                snprintf(nick, sizeof(nick), "%s", slash + 1);
            }
            if (c->in_encrypted) {
                if (c->in_delay || !nick[0] || strcmp(nick, c->cfg->xmpp_nick) == 0) {
                } else if (!c->omemo || !c->omemo_key_match || !c->omemo_payload_buf[0]) {
                    fprintf(stderr, "xmpp omemo skipped (no key for rid=%u) from %s ns=%s sid=%u rids=[%s]\n",
                            c->omemo ? omemo_get_device_id(c->omemo) : 0,
                            c->stanza_from, c->omemo_ns, c->omemo_sid, c->omemo_rids);
                    char reply[384];
                    snprintf(reply, sizeof(reply), "%s: pls add me on contact! ):<", nick);
                    xmpp_send_muc(c, room, reply, NULL);
                } else {
                    const char *sender_jid = muc_map_get(c, nick);
                    if (!sender_jid) {
                        fprintf(stderr, "xmpp omemo skipped (unknown bare jid) for %s\n", nick);
                    } else {
                        char plaintext[16384];
                        if (omemo_decrypt_message(c->omemo, sender_jid, c->omemo_sid,
                                                  c->omemo_key_buf, c->omemo_key_is_prekey,
                                                  c->omemo_iv_buf, c->omemo_payload_buf,
                                                  plaintext, sizeof(plaintext))) {
                            fprintf(stderr, "xmpp omemo decrypted message from %s\n", nick);
                            if (c->cb) c->cb(room, nick, plaintext, c->oob_buf, c->userdata);
                        }
                    }
                }
            } else if (!c->in_delay && (c->body_buf[0] || c->oob_buf[0])) {
                if (nick[0] && strcmp(nick, c->cfg->xmpp_nick) != 0 && c->cb) {
                    c->cb(room, nick, c->body_buf, c->oob_buf, c->userdata);
                }
            }
        }
        c->stanza_name[0] = '\0';
        c->in_challenge = false;
        c->in_success = false;
        c->in_failure = false;
    }

    c->depth--;
}

static void reset_parser(XmppClient *c) {
    if (c->parser) XML_ParserFree(c->parser);
    c->parser = XML_ParserCreate(NULL);
    XML_SetUserData(c->parser, c);
    XML_SetElementHandler(c->parser, on_start_elem, on_end_elem);
    XML_SetCharacterDataHandler(c->parser, on_char_data);
    c->depth = 0;
    c->stanza_name[0] = '\0';
    c->in_body = c->in_oob = c->in_oob_url = c->in_delay = c->in_encrypted = false;
    c->in_mechanism = c->in_challenge = c->in_success = c->in_failure = false;
    c->in_jid = c->in_put_header = false;
}

static int tcp_connect(const char *host, int port) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);
    struct addrinfo hints, *res = NULL, *p;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port_str, &hints, &res) != 0) return -1;
    int sock = -1;
    for (p = res; p; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) continue;
        if (connect(sock, p->ai_addr, p->ai_addrlen) == 0) break;
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);
    return sock;
}

static bool upgrade_tls(XmppClient *c) {
    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl) return false;
    SSL_set_fd(c->ssl, c->sock);
    SSL_set_tlsext_host_name(c->ssl, c->cfg->xmpp_domain);
    if (SSL_connect(c->ssl) != 1) {
        fprintf(stderr, "xmpp tls handshake failed\n");
        SSL_free(c->ssl);
        c->ssl = NULL;
        return false;
    }
    pthread_mutex_lock(&c->write_mu);
    c->use_tls = true;
    pthread_mutex_unlock(&c->write_mu);
    return true;
}

XmppClient *xmpp_create(const Config *cfg, xmpp_muc_callback cb, void *userdata) {
    XmppClient *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->cfg = cfg;
    c->cb = cb;
    c->userdata = userdata;
    c->sock = -1;
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_default_verify_paths(c->ssl_ctx);
    c->omemo = omemo_create("omemo.db");
    pthread_mutex_init(&c->write_mu, NULL);
    pthread_mutex_init(&c->slot_mu, NULL);
    pthread_cond_init(&c->slot_cv, NULL);
    return c;
}

void xmpp_destroy(XmppClient *c) {
    if (!c) return;
    if (c->parser) XML_ParserFree(c->parser);
    if (c->omemo) omemo_destroy(c->omemo);
    if (c->ssl) SSL_free(c->ssl);
    if (c->ssl_ctx) SSL_CTX_free(c->ssl_ctx);
    if (c->sock >= 0) close(c->sock);
    pthread_mutex_destroy(&c->write_mu);
    pthread_mutex_destroy(&c->slot_mu);
    pthread_cond_destroy(&c->slot_cv);
    free(c);
}

void xmpp_run_loop(XmppClient *c, volatile int *stop_flag) {
    while (!(*stop_flag)) {
        c->state = ST_STREAM_INIT;
        c->use_tls = false;
        c->joined_muc = false;
        c->conn_failed = false;
        c->stream_reset = false;
        c->upload_domain[0] = '\0';

        c->sock = tcp_connect(c->cfg->xmpp_host, c->cfg->xmpp_port);
        if (c->sock < 0) {
            fprintf(stderr, "xmpp connect to %s:%d failed, retry in 5s\n",
                    c->cfg->xmpp_host, c->cfg->xmpp_port);
            sleep(5);
            continue;
        }

        reset_parser(c);
        send_stream_header(c);

        char buf[8192];
        while (!(*stop_flag) && !c->conn_failed) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(c->sock, &rfds);
            struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
            int rc = select(c->sock + 1, &rfds, NULL, NULL, &tv);
            if (rc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (rc == 0) {
                if (c->state == ST_READY && time(NULL) - c->last_ping >= 60) {
                    char ping[256];
                    snprintf(ping, sizeof(ping),
                             "<iq type='get' to='%s' id='ping_%u'>"
                             "<ping xmlns='urn:xmpp:ping'/></iq>",
                             c->cfg->xmpp_domain, ++c->iq_seq);
                    xmpp_raw_send(c, ping);
                    c->last_ping = time(NULL);
                }
                continue;
            }

            int n;
            if (c->use_tls && c->ssl) n = SSL_read(c->ssl, buf, sizeof(buf) - 1);
            else n = (int)recv(c->sock, buf, sizeof(buf) - 1, 0);
            if (n <= 0) break;
            buf[n] = '\0';

            if (XML_Parse(c->parser, buf, n, 0) == XML_STATUS_ERROR) {
                fprintf(stderr, "xmpp xml error: %s\n",
                        XML_ErrorString(XML_GetErrorCode(c->parser)));
                break;
            }

            if (c->stream_reset) {
                c->stream_reset = false;
                if (c->state == ST_STARTTLS_WAIT) {
                    if (!upgrade_tls(c)) break;
                    c->state = ST_STREAM_TLS;
                }
                reset_parser(c);
                send_stream_header(c);
            }
        }

        pthread_mutex_lock(&c->write_mu);
        c->use_tls = false;
        if (c->ssl) {
            SSL_shutdown(c->ssl);
            SSL_free(c->ssl);
            c->ssl = NULL;
        }
        if (c->sock >= 0) {
            close(c->sock);
            c->sock = -1;
        }
        pthread_mutex_unlock(&c->write_mu);

        if (!(*stop_flag)) {
            fprintf(stderr, "xmpp disconnected, reconnecting in 5s\n");
            sleep(5);
        }
    }
}

bool xmpp_send_muc(XmppClient *c, const char *room, const char *body, const char *oob_url) {
    if (c->state != ST_READY) return false;
    char esc_room[384], esc_body[16384], esc_oob[4096];
    xml_escape(room, esc_room, sizeof(esc_room));
    xml_escape(body ? body : "", esc_body, sizeof(esc_body));

    char xml[21000];
    if (oob_url && oob_url[0]) {
        xml_escape(oob_url, esc_oob, sizeof(esc_oob));
        snprintf(xml, sizeof(xml),
                 "<message type='groupchat' to='%s'>"
                 "<body>%s</body>"
                 "<x xmlns='jabber:x:oob'><url>%s</url></x>"
                 "</message>",
                 esc_room, esc_body, esc_oob);
    } else {
        snprintf(xml, sizeof(xml),
                 "<message type='groupchat' to='%s'><body>%s</body></message>",
                 esc_room, esc_body);
    }
    return xmpp_raw_send(c, xml);
}

bool xmpp_upload_file(
    XmppClient *c,
    const char *filepath,
    const char *filename,
    size_t file_size,
    const char *content_type,
    char *out_url,
    size_t url_size
) {
    if (c->state != ST_READY || !c->upload_domain[0]) return false;

    pthread_mutex_lock(&c->slot_mu);
    memset(&c->slot, 0, sizeof(c->slot));
    snprintf(c->slot.req_id, sizeof(c->slot.req_id), "up_%u", ++c->iq_seq);

    char esc_fn[512], esc_ct[256], esc_dom[384];
    xml_escape(filename, esc_fn, sizeof(esc_fn));
    xml_escape(content_type, esc_ct, sizeof(esc_ct));
    xml_escape(c->upload_domain, esc_dom, sizeof(esc_dom));

    char iq[1536];
    snprintf(iq, sizeof(iq),
             "<iq type='get' to='%s' id='%s'>"
             "<request xmlns='urn:xmpp:http:upload:0' filename='%s' size='%zu' content-type='%s'/>"
             "</iq>",
             esc_dom, c->slot.req_id, esc_fn, file_size, esc_ct);
    xmpp_raw_send(c, iq);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 15;
    while (!c->slot.ready && !c->slot.error) {
        if (pthread_cond_timedwait(&c->slot_cv, &c->slot_mu, &ts) == ETIMEDOUT) break;
    }

    bool got_slot = c->slot.ready;
    UploadSlot slot = c->slot;
    c->slot.req_id[0] = '\0';
    pthread_mutex_unlock(&c->slot_mu);

    if (!got_slot) return false;

    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;

    CURL *curl = curl_easy_init();
    if (!curl) {
        fclose(fp);
        return false;
    }

    struct curl_slist *hdrs = NULL;
    char ct_hdr[256];
    snprintf(ct_hdr, sizeof(ct_hdr), "Content-Type: %s", content_type);
    hdrs = curl_slist_append(hdrs, ct_hdr);
    for (int i = 0; i < slot.hdr_count; i++) {
        char h[600];
        snprintf(h, sizeof(h), "%s: %s", slot.hdr_names[i], slot.hdr_vals[i]);
        hdrs = curl_slist_append(hdrs, h);
    }

    curl_easy_setopt(curl, CURLOPT_URL, slot.put_url);
    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_READDATA, fp);
    curl_easy_setopt(curl, CURLOPT_INFILESIZE_LARGE, (curl_off_t)file_size);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode res = curl_easy_perform(curl);
    long code = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    fclose(fp);

    if (res != CURLE_OK || code < 200 || code >= 300) {
        fprintf(stderr, "xmpp http upload put failed (http %ld)\n", code);
        return false;
    }

    snprintf(out_url, url_size, "%s", slot.get_url);
    return true;
}
