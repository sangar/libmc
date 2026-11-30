#include "mc/net/dkim.h"

#include "mail_domain.h"
#include "mail_header.h"
#include "mc/core/base.h"
#include "mc/crypto/sha256.h"
#include "mc/encoding/base64.h"
#include "mc/net/signature.h"
#include "mail_taglist.h"

enum { MAX_SIGNATURES = 8, MIN_KEY_BITS = 1024, HEADER_B_LEN = 8 };

static String without_fws(Arena *arena, String text)
{
    StringBuilder out = str_builder_create(arena, text.len);
    for (size_t i = 0; i < text.len; i++) {
        char c = text.data[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            str_builder_append_char(&out, c);
        }
    }
    return str_builder_finish(&out);
}

// Signature is what a DKIM-Signature field says, read and checked.
typedef struct Signature {
    String field;
    bool relaxed_header;
    bool relaxed_body;
    String domain;
    String selector;
    String auid_domain; // the domain of i=, d= when there is none
    StringList headers; // h=
    String b;
    String bh;
    bool has_length;
    uint64_t length;
} Signature;

static bool parse_canonicalization(String text, bool *relaxed)
{
    *relaxed = str_equal(text, S("relaxed"));
    return *relaxed || str_equal(text, S("simple"));
}

// read_signature reads field into signature, and gives the result that ends
// verification before any key is looked up: a malformed or expired
// signature, or one of an algorithm not supported. DKIM_PASS lets it go on.
static DkimResult read_signature(Arena *arena, String field, int64_t now, Signature *signature, DkimSignature *out)
{
    MailTags tags;
    String version = { 0 };
    String algorithm = { 0 };
    String b = { 0 };
    String bh = { 0 };
    String headers = { 0 };
    *signature = (Signature){ .field = field };
    if (!mail_taglist_parse(arena, mail_header_value(field), &tags)) {
        return DKIM_PERMERROR;
    }
    unused(mail_taglist_find(&tags, "d", &out->domain));
    unused(mail_taglist_find(&tags, "s", &out->selector));
    if (mail_taglist_find(&tags, "b", &b)) {
        String text = without_fws(arena, b);
        out->header_b = str_slice(text, 0, min_size(text.len, HEADER_B_LEN));
    }
    signature->domain = out->domain;
    signature->selector = out->selector;
    if (!mail_taglist_find(&tags, "v", &version) || !mail_taglist_find(&tags, "a", &algorithm) || b.len == 0 ||
        !mail_taglist_find(&tags, "bh", &bh) || !mail_taglist_find(&tags, "h", &headers) || out->domain.len == 0 ||
        out->selector.len == 0 || !str_equal(version, S("1"))) {
        return DKIM_PERMERROR;
    }
    if (str_equal(algorithm, S("ed25519-sha256"))) {
        return DKIM_NEUTRAL;
    }
    // rsa-sha1 is refused, as RFC 8301 3.1 requires.
    if (!str_equal(algorithm, S("rsa-sha256")) || !base64_decode(arena, without_fws(arena, b), BASE64_STANDARD, &signature->b) ||
        !base64_decode(arena, without_fws(arena, bh), BASE64_STANDARD, &signature->bh)) {
        return DKIM_PERMERROR;
    }
    String canonicalization = S("simple/simple");
    unused(mail_taglist_find(&tags, "c", &canonicalization));
    String header_method;
    String body_method;
    if (!str_cut(canonicalization, '/', &header_method, &body_method)) {
        header_method = canonicalization;
        body_method = S("simple");
    }
    if (!parse_canonicalization(header_method, &signature->relaxed_header) ||
        !parse_canonicalization(body_method, &signature->relaxed_body)) {
        return DKIM_PERMERROR;
    }
    StringList names = str_split(arena, headers, ':');
    for (size_t i = 0; i < names.count; i++) {
        String name = mail_taglist_trim(names.items[i]);
        if (name.len == 0) {
            return DKIM_PERMERROR;
        }
        strlist_push(arena, &signature->headers, name);
    }
    // The From field must be signed, RFC 6376 5.4.
    if (!mail_taglist_has_item(arena, headers, ':', S("from"))) {
        return DKIM_PERMERROR;
    }
    String auid = { 0 };
    size_t at = 0;
    signature->auid_domain = signature->domain;
    if (mail_taglist_find(&tags, "i", &auid)) {
        if (!str_find_last_char(auid, '@', &at) || !mail_domain_is_within(str_slice(auid, at + 1, auid.len), signature->domain)) {
            return DKIM_PERMERROR;
        }
        signature->auid_domain = str_slice(auid, at + 1, auid.len);
    }
    String text = { 0 };
    if (mail_taglist_find(&tags, "l", &text)) {
        signature->has_length = true;
        if (!str_is_digits(text) || !str_parse_u64(text, &signature->length)) {
            return DKIM_PERMERROR;
        }
    }
    if (mail_taglist_find(&tags, "q", &text) && !mail_taglist_has_item(arena, text, ':', S("dns/txt"))) {
        return DKIM_PERMERROR;
    }
    uint64_t expires = 0;
    uint64_t signed_at = 0;
    if (mail_taglist_find(&tags, "x", &text)) {
        if (!str_is_digits(text) || !str_parse_u64(text, &expires) || (uint64_t)now > expires) {
            return DKIM_PERMERROR;
        }
        String timestamp = { 0 };
        if (mail_taglist_find(&tags, "t", &timestamp) && str_parse_u64(timestamp, &signed_at) && expires < signed_at) {
            return DKIM_PERMERROR;
        }
    }
    return DKIM_PASS;
}

// lookup_key finds the selector's RSA key for the signature's domain, RFC
// 6376 3.6, as DER in *key. DKIM_PASS means it found one.
static DkimResult lookup_key(DnsResolver *resolver, Arena *arena, const Signature *signature, String *key)
{
    String name = str_format(arena, "%.*s._domainkey.%.*s", (int)signature->selector.len, signature->selector.data,
                             (int)signature->domain.len, signature->domain.data);
    DnsRecords records = { 0 };
    Error e = dns_lookup(resolver, arena, name, DNS_TXT, &records, nullptr);
    if (e == ERR_TIMEOUT || e == ERR_NETWORK) {
        return DKIM_TEMPERROR;
    }
    for (size_t i = 0; e == ERR_OK && i < records.count; i++) {
        MailTags tags;
        String text = { 0 };
        String encoded = { 0 };
        if (!mail_taglist_parse(arena, records.items[i].data, &tags) ||
            (mail_taglist_find(&tags, "v", &text) && !str_equal(text, S("DKIM1"))) ||
            (mail_taglist_find(&tags, "k", &text) && !str_equal(text, S("rsa"))) ||
            (mail_taglist_find(&tags, "h", &text) && !mail_taglist_has_item(arena, text, ':', S("sha256"))) ||
            (mail_taglist_find(&tags, "s", &text) && !mail_taglist_has_item(arena, text, ':', S("*")) &&
             !mail_taglist_has_item(arena, text, ':', S("email"))) ||
            !mail_taglist_find(&tags, "p", &encoded)) {
            continue;
        }
        // An empty p= revokes the key, RFC 6376 3.6.1. The s flag binds i=
        // to d= itself, not a domain below it.
        if (encoded.len == 0 || !base64_decode(arena, without_fws(arena, encoded), BASE64_STANDARD, key) ||
            (mail_taglist_find(&tags, "t", &text) && mail_taglist_has_item(arena, text, ':', S("s")) &&
             !mail_domain_equal(signature->auid_domain, signature->domain))) {
            return DKIM_PERMERROR;
        }
        return DKIM_PASS;
    }
    return DKIM_PERMERROR;
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t';
}

// relaxed_header is field as RFC 6376 3.4.2 has it: the name in lowercase
// and the value unfolded, each run of whitespace one space and none at
// either end, then CRLF.
static String relaxed_header(Arena *arena, String field)
{
    String value = mail_header_value(field);
    StringBuilder out = str_builder_create(arena, field.len);
    str_builder_append(&out, str_lower_ascii(arena, mail_header_name(field))); // modern-c: allow ascii-text
    str_builder_append_char(&out, ':');
    bool space = false;
    bool started = false;
    for (size_t i = 0; i < value.len; i++) {
        char c = value.data[i];
        if (c == '\r' || c == '\n') {
            continue;
        }
        if (is_space(c)) {
            space = started;
            continue;
        }
        if (space) {
            str_builder_append_char(&out, ' ');
            space = false;
        }
        str_builder_append_char(&out, c);
        started = true;
    }
    str_builder_append(&out, S("\r\n"));
    return str_builder_finish(&out);
}

static String canonical_header(Arena *arena, String field, bool relaxed)
{
    return relaxed ? relaxed_header(arena, field) : field;
}

// canonical_body is body as RFC 6376 3.4.3 and 3.4.4 have it: without empty
// lines at its end, and in relaxed form each run of whitespace one space and
// none at a line's end. An empty simple body is one CRLF, an empty relaxed
// body nothing.
static String canonical_body(Arena *arena, String body, bool relaxed)
{
    StringBuilder out = str_builder_create(arena, body.len + 2);
    if (!relaxed) {
        str_builder_append(&out, body);
    }
    for (size_t at = 0; relaxed && at < body.len;) {
        size_t end = body.len - at;
        unused(str_find(str_slice(body, at, body.len), S("\r\n"), &end));
        String line = str_slice(body, at, at + end);
        bool space = false;
        for (size_t i = 0; i < line.len; i++) {
            if (is_space(line.data[i])) {
                space = true;
                continue;
            }
            if (space) {
                str_builder_append_char(&out, ' ');
                space = false;
            }
            str_builder_append_char(&out, line.data[i]);
        }
        str_builder_append(&out, S("\r\n"));
        at += end + 2;
    }
    String text = str_builder_finish(&out);
    while (str_ends_with(text, S("\r\n\r\n"))) {
        text.len -= 2;
    }
    if (relaxed) {
        return str_equal(text, S("\r\n")) ? S("") : text;
    }
    return text.len == 0 ? S("\r\n") : text;
}

// without_b_value is the signature's field with the value of its b= tag
// removed, whitespace and all, as RFC 6376 3.5 hashes it.
static String without_b_value(Arena *arena, String field)
{
    size_t colon = 0;
    unused(str_find_char(field, ':', &colon));
    StringBuilder out = str_builder_create(arena, field.len);
    str_builder_append(&out, str_slice(field, 0, colon + 1));
    StringList specs = str_split(arena, str_slice(field, colon + 1, field.len), ';');
    for (size_t i = 0; i < specs.count; i++) {
        String spec = specs.items[i];
        size_t equals = 0;
        bool is_b = str_find_char(spec, '=', &equals) && str_equal(mail_taglist_trim(str_slice(spec, 0, equals)), S("b"));
        str_builder_append(&out, is_b ? str_slice(spec, 0, equals + 1) : spec);
        if (i + 1 < specs.count) {
            str_builder_append_char(&out, ';');
        }
    }
    return str_builder_finish(&out);
}

// header_hash is the SHA-256 of the signed fields, each the bottom-most not
// yet hashed of its name, RFC 6376 5.4.2, then of the signature's own field.
static void header_hash(Arena *arena, const Signature *signature, StringList fields, uint8_t digest[SHA256_LEN])
{
    Sha256 hash;
    sha256_init(&hash);
    bool *hashed = arena_push(arena, fields.count + 1);
    for (size_t i = 0; i < signature->headers.count; i++) {
        for (size_t j = fields.count; j > 0; j--) {
            String field = fields.items[j - 1];
            if (!hashed[j - 1] && str_equal_ignore_case(mail_header_name(field), signature->headers.items[i])) { // modern-c: allow ascii-text
                String canonical = canonical_header(arena, field, signature->relaxed_header);
                sha256_update(&hash, canonical.data, canonical.len);
                hashed[j - 1] = true;
                break;
            }
        }
    }
    String own = str_trim_suffix(canonical_header(arena, without_b_value(arena, signature->field), signature->relaxed_header),
                                 S("\r\n"));
    sha256_update(&hash, own.data, own.len);
    sha256_final(&hash, digest);
}

static DkimSignature verify(DnsResolver *resolver, Arena *arena, String field, StringList fields, String body,
                            int64_t now)
{
    DkimSignature out = { 0 };
    Signature signature;
    out.result = read_signature(arena, field, now, &signature, &out);
    String key = { 0 };
    if (out.result == DKIM_PASS) {
        out.result = lookup_key(resolver, arena, &signature, &key);
    }
    if (out.result != DKIM_PASS) {
        return out;
    }
    String canonical = canonical_body(arena, body, signature.relaxed_body);
    if (signature.has_length && signature.length > canonical.len) {
        out.result = DKIM_FAIL;
        return out;
    }
    uint8_t body_digest[SHA256_LEN];
    sha256(signature.has_length ? str_slice(canonical, 0, (size_t)signature.length) : canonical, body_digest);
    if (!str_equal(signature.bh, (String){ (const char *)body_digest, SHA256_LEN })) {
        out.result = DKIM_FAIL;
        return out;
    }
    uint8_t digest[SHA256_LEN];
    header_hash(arena, &signature, fields, digest);
    size_t bits = 0;
    bool valid = false;
    Error e = signature_verify_rsa_sha256(key, digest, signature.b, &bits, &valid, nullptr);
    if (e != ERR_OK || bits < MIN_KEY_BITS) {
        out.result = e == ERR_OK || e == ERR_PARSE ? DKIM_PERMERROR : DKIM_TEMPERROR;
        return out;
    }
    out.result = valid ? DKIM_PASS : DKIM_FAIL;
    return out;
}

DkimSignatures dkim_verify(DnsResolver *resolver, Arena *arena, String content, int64_t now)
{
    size_t body_start = 0;
    StringList fields = mail_header_fields(arena, content, &body_start);
    String body = str_slice(content, body_start, content.len);
    DkimSignatures signatures = { .items = arena_push(arena, MAX_SIGNATURES * sizeof(DkimSignature)) };
    for (size_t i = 0; i < fields.count && signatures.count < MAX_SIGNATURES; i++) {
        if (str_equal_ignore_case(mail_header_name(fields.items[i]), S("DKIM-Signature"))) { // modern-c: allow ascii-text
            signatures.items[signatures.count++] = verify(resolver, arena, fields.items[i], fields, body, now);
        }
    }
    return signatures;
}

String dkim_result_name(DkimResult result)
{
    static const char *const NAMES[] = {
        [DKIM_NONE] = "none",       [DKIM_PASS] = "pass",           [DKIM_FAIL] = "fail",
        [DKIM_NEUTRAL] = "neutral", [DKIM_TEMPERROR] = "temperror", [DKIM_PERMERROR] = "permerror",
    };
    return S(NAMES[result]);
}
