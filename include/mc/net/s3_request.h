#pragma once

#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/net/http.h"
#include "mc/text/str.h"

// S3 requests without the network: this signs a URL, and the caller sends it
// with the HTTP client it has, such as the platform's own. s3.h is the client
// that also sends.

typedef struct S3Credentials {
    String access_key;
    String secret_key;
    // session_token comes with temporary credentials; empty for long-term keys.
    String session_token;
} S3Credentials;

// S3Location is where requests go and who signs them.
typedef struct S3Location {
    // endpoint is scheme://host[:port], http:// or https://.
    String endpoint;
    String region;
    // bucket is empty only to list the buckets.
    String bucket;
    // path_style puts the bucket in the path, endpoint/bucket/key, instead of
    // in the host name, bucket.endpoint/key.
    bool path_style;
    S3Credentials credentials;
} S3Location;

typedef struct S3Request {
    // method is GET, HEAD, PUT, POST or DELETE.
    String method;
    // key is not encoded; empty for the bucket itself.
    String key;
    // query is not encoded and may come in any order.
    const HttpHeader *query;
    size_t query_count;
    // headers are signed, so the caller must send them exactly as given, such
    // as Content-Type, or If-None-Match: * to refuse to overwrite.
    const HttpHeader *headers;
    size_t header_count;
} S3Request;

// s3_presign writes the URL that performs request until expires_seconds after
// unix_seconds, the current time; S3 allows up to seven days. Whoever holds
// the URL can use it, and it carries the session token, so keep it out of
// logs. The signature does not cover the body. An endpoint that is not
// http:// or https://, a missing key pair or region, a key without a bucket,
// or an expiry out of range is ERR_INVALID_ARGUMENT.
[[nodiscard]] Error s3_presign(Arena *arena, const S3Location *location, const S3Request *request, int64_t unix_seconds,
                               int64_t expires_seconds, String *url, Err *err);
