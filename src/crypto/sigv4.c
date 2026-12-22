#include "mc/crypto/sigv4.h"

#include "mc/container/sort.h"
#include "mc/crypto/sha256.h"
#include "mc/text/fmt.h"

static const char ALGORITHM[] = "AWS4-HMAC-SHA256";

// Field is a header or a query parameter.
typedef struct {
    String name;
    String value;
} Field;

typedef struct {
    Field *items;
    size_t count;
} Fields;

static int compare_names(const void *context, const void *a, const void *b)
{
    return str_compare(((const Field *)a)->name, ((const Field *)b)->name);
}

// canonical_value trims the value and collapses each run of spaces to one, as the signature wants.
static String canonical_value(Arena *arena, String value)
{
    return str_join(arena, str_fields(arena, value), S(" "));
}

// merge_repeated_names joins the values of a repeated name with commas, in the
// order given, since the signature covers each name once.
static void merge_repeated_names(Arena *arena, Fields *sorted)
{
    size_t merged = 0;
    for (size_t i = 0; i < sorted->count; i++) {
        Field field = sorted->items[i];
        Field *last = merged > 0 ? &sorted->items[merged - 1] : nullptr;
        if (last != nullptr && str_equal(last->name, field.name)) {
            last->value = str_format(arena, "%.*s,%.*s", (int)last->value.len, last->value.data, (int)field.value.len,
                                     field.value.data);
        } else {
            sorted->items[merged++] = field;
        }
    }
    sorted->count = merged;
}

// signed_headers returns Host and the request's further headers, and X-Amz-Date when it is one, sorted by name.
static Fields signed_headers(Arena *arena, const SigV4Request *request, bool date_is_header)
{
    Fields headers = { .items = arena_push(arena, arena_size_mul(request->headers.count + 2, sizeof(Field))) };
    headers.items[headers.count++] = (Field){ S("host"), request->host };
    if (date_is_header) {
        headers.items[headers.count++] = (Field){ S("x-amz-date"), request->amz_date };
    }
    for (size_t i = 0; i < request->headers.count; i++) {
        String name;
        String value;
        str_cut(request->headers.items[i], ':', &name, &value);
        headers.items[headers.count++] =
            (Field){ str_lower_ascii(arena, str_trim(name)), canonical_value(arena, value) }; // modern-c: allow ascii-text
    }
    sort_stable(arena, headers.items, headers.count, sizeof(Field), compare_names, nullptr);
    merge_repeated_names(arena, &headers);
    return headers;
}

static String joined_names(Arena *arena, Fields headers)
{
    StringList names = { 0 };
    for (size_t i = 0; i < headers.count; i++) {
        strlist_push(arena, &names, headers.items[i].name);
    }
    return str_join(arena, names, S(";"));
}

static String hex_sha256(Arena *arena, String data)
{
    uint8_t digest[SHA256_LEN];
    sha256(data, digest);
    return hex_encode(arena, digest, sizeof digest);
}

static String hmac(Arena *arena, String key, String data)
{
    uint8_t *digest = arena_push(arena, SHA256_LEN);
    hmac_sha256(key, data, digest);
    return (String){ (const char *)digest, SHA256_LEN };
}

static String credential_scope(Arena *arena, const SigV4Request *request, const SigV4Credentials *credentials)
{
    String date = str_slice(request->amz_date, 0, 8);
    return str_format(arena, "%.*s/%.*s/%.*s/aws4_request", (int)date.len, date.data, (int)credentials->region.len, credentials->region.data,
                      (int)credentials->service.len, credentials->service.data);
}

// signature returns the hex signature of the request with query in place of its own.
static String signature(Arena *arena, const SigV4Request *request, const SigV4Credentials *credentials, String query,
                        Fields headers)
{
    StringBuilder canonical = str_builder_create(arena, 512);
    str_builder_append_format(&canonical, "%.*s\n%.*s\n%.*s\n", (int)request->method.len, request->method.data,
                              (int)request->path.len, request->path.data, (int)query.len, query.data);
    for (size_t i = 0; i < headers.count; i++) {
        Field header = headers.items[i];
        str_builder_append_format(&canonical, "%.*s:%.*s\n", (int)header.name.len, header.name.data,
                                  (int)header.value.len, header.value.data);
    }
    String names = joined_names(arena, headers);
    str_builder_append_format(&canonical, "\n%.*s\n%.*s", (int)names.len, names.data, (int)request->payload_hash.len,
                              request->payload_hash.data);

    String scope = credential_scope(arena, request, credentials);
    String request_hash = hex_sha256(arena, str_builder_finish(&canonical));
    String to_sign = str_format(arena, "%s\n%.*s\n%.*s\n%.*s", ALGORITHM, (int)request->amz_date.len,
                                request->amz_date.data, (int)scope.len, scope.data, (int)request_hash.len,
                                request_hash.data);
    String date = str_slice(request->amz_date, 0, 8);
    String key = sigv4_signing_key(arena, credentials->secret_key, date, credentials->region, credentials->service);
    String digest = hmac(arena, key, to_sign);
    return hex_encode(arena, (const uint8_t *)digest.data, digest.len);
}

String sigv4_authorization(Arena *arena, SigV4Request request, SigV4Credentials credentials)
{
    Fields headers = signed_headers(arena, &request, true);
    String names = joined_names(arena, headers);
    String scope = credential_scope(arena, &request, &credentials);
    String signature_hex = signature(arena, &request, &credentials, request.query, headers);
    return str_format(arena, "%s Credential=%.*s/%.*s, SignedHeaders=%.*s, Signature=%.*s", ALGORITHM,
                      (int)credentials.access_key.len, credentials.access_key.data, (int)scope.len, scope.data,
                      (int)names.len, names.data, (int)signature_hex.len, signature_hex.data);
}

static int compare_parameters(const void *context, const void *a, const void *b)
{
    int order = compare_names(context, a, b);
    return order != 0 ? order : str_compare(((const Field *)a)->value, ((const Field *)b)->value);
}

String sigv4_presigned_query(Arena *arena, SigV4Request request, SigV4Credentials credentials, int64_t expires_seconds)
{
    Fields headers = signed_headers(arena, &request, false);
    String scope = credential_scope(arena, &request, &credentials);
    String credential = str_format(arena, "%.*s/%.*s", (int)credentials.access_key.len, credentials.access_key.data,
                                   (int)scope.len, scope.data);
    const Field signing[] = {
        { S("X-Amz-Algorithm"), S(ALGORITHM) },
        { S("X-Amz-Credential"), str_percent_encode(arena, credential, false) },
        { S("X-Amz-Date"), request.amz_date },
        { S("X-Amz-Expires"), str_format(arena, "%lld", (long long)expires_seconds) },
        { S("X-Amz-SignedHeaders"), str_percent_encode(arena, joined_names(arena, headers), false) },
    };
    StringList given = request.query.len > 0 ? str_split(arena, request.query, '&') : (StringList){ 0 };
    Fields parameters = { .items = arena_push(arena, arena_size_mul(given.count + countof(signing), sizeof(Field))) };
    for (size_t i = 0; i < countof(signing); i++) {
        parameters.items[parameters.count++] = signing[i];
    }
    for (size_t i = 0; i < given.count; i++) {
        Field *parameter = &parameters.items[parameters.count++];
        str_cut(given.items[i], '=', &parameter->name, &parameter->value);
    }
    sort_stable(arena, parameters.items, parameters.count, sizeof(Field), compare_parameters, nullptr);
    StringBuilder query = str_builder_create(arena, 512);
    for (size_t i = 0; i < parameters.count; i++) {
        Field parameter = parameters.items[i];
        str_builder_append_format(&query, "%s%.*s=%.*s", i > 0 ? "&" : "", (int)parameter.name.len, parameter.name.data,
                                  (int)parameter.value.len, parameter.value.data);
    }
    String canonical = str_builder_finish(&query);
    String signature_hex = signature(arena, &request, &credentials, canonical, headers);
    return str_format(arena, "%.*s&X-Amz-Signature=%.*s", (int)canonical.len, canonical.data, (int)signature_hex.len,
                      signature_hex.data);
}

String sigv4_signing_key(Arena *arena, String secret_key, String date, String region, String service)
{
    String key = hmac(arena, str_concat(arena, S("AWS4"), secret_key), date);
    key = hmac(arena, key, region);
    key = hmac(arena, key, service);
    return hmac(arena, key, S("aws4_request"));
}

String sigv4_payload_hash(Arena *arena, String payload)
{
    return hex_sha256(arena, payload);
}

String sigv4_date(Arena *arena, int64_t unix_seconds)
{
    String rfc3339 = fmt_rfc3339(arena, unix_seconds * NS_PER_SECOND, 0, false);
    return str_replace_all(arena, str_replace_all(arena, rfc3339, S("-"), S("")), S(":"), S(""));
}
