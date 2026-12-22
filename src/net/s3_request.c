#include "mc/net/s3_request.h"

#include "mc/crypto/sigv4.h"
#include "s3_url.h"

enum { MAX_PRESIGN_SECONDS = 7 * 24 * 60 * 60 };

[[nodiscard]] static Error check_presign(const S3Location *location, const S3Request *request, int64_t expires_seconds,
                                         Err *err)
{
    if (location->credentials.access_key.len == 0 || location->credentials.secret_key.len == 0) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: no access key and secret key");
    }
    if (location->region.len == 0) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: no region");
    }
    if (location->bucket.len == 0 && request->key.len > 0) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: a key without a bucket");
    }
    if (expires_seconds < 1 || expires_seconds > MAX_PRESIGN_SECONDS) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: a presigned URL lasts from a second to seven days, not %lld s",
                       (long long)expires_seconds);
    }
    return ERR_OK;
}

// query_with_token adds the session token, which S3 wants signed, to the request's parameters.
static String query_with_token(Arena *arena, const S3Request *request, String session_token)
{
    HttpHeader *parameters = arena_push(arena, arena_size_mul(request->query_count + 1, sizeof *parameters));
    size_t count = 0;
    for (size_t i = 0; i < request->query_count; i++) {
        parameters[count++] = request->query[i];
    }
    if (session_token.len > 0) {
        parameters[count++] = (HttpHeader){ S("X-Amz-Security-Token"), session_token };
    }
    return s3_canonical_query(arena, parameters, count);
}

Error s3_presign(Arena *arena, const S3Location *location, const S3Request *request, int64_t unix_seconds,
                 int64_t expires_seconds, String *url, Err *err)
{
    S3Address address = { 0 };
    Error e = check_presign(location, request, expires_seconds, err);
    if (e == ERR_OK) {
        e = s3_address(arena, location->endpoint, location->bucket, location->path_style, &address, err);
    }
    if (e != ERR_OK) {
        return e;
    }
    StringList headers = { 0 };
    for (size_t i = 0; i < request->header_count; i++) {
        String name = request->headers[i].name;
        String value = request->headers[i].value;
        strlist_push(arena, &headers, str_format(arena, "%.*s: %.*s", (int)name.len, name.data, (int)value.len, value.data));
    }
    SigV4Request signing = {
        .method = request->method,
        .path = s3_canonical_path(arena, location->bucket, location->path_style, request->key),
        .query = query_with_token(arena, request, location->credentials.session_token),
        .host = address.host,
        .amz_date = sigv4_date(arena, unix_seconds),
        .headers = headers,
        .payload_hash = S("UNSIGNED-PAYLOAD"),
    };
    SigV4Credentials credentials = {
        .access_key = location->credentials.access_key,
        .secret_key = location->credentials.secret_key,
        .region = location->region,
        .service = S("s3"),
    };
    String query = sigv4_presigned_query(arena, signing, credentials, expires_seconds);
    *url = str_format(arena, "%.*s://%.*s%.*s?%.*s", (int)address.scheme.len, address.scheme.data, (int)address.host.len,
                      address.host.data, (int)signing.path.len, signing.path.data, (int)query.len, query.data);
    return ERR_OK;
}

S3Request s3_list_request(Arena *arena, const S3ListOptions *options)
{
    HttpHeader *query = arena_push(arena, 4 * sizeof *query);
    size_t count = 0;
    query[count++] = (HttpHeader){ S("list-type"), S("2") };
    query[count++] = (HttpHeader){ S("prefix"), options->prefix };
    if (options->delimiter.len > 0) {
        query[count++] = (HttpHeader){ S("delimiter"), options->delimiter };
    }
    if (options->continuation_token.len > 0) {
        query[count++] = (HttpHeader){ S("continuation-token"), options->continuation_token };
    }
    return (S3Request){ .method = S("GET"), .query = query, .query_count = count };
}
