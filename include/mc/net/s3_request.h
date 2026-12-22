#pragma once

#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/net/http.h"
#include "mc/text/str.h"

// S3 requests and replies without the network: this signs a URL, the caller
// sends it with the HTTP client it has, such as the platform's own, and this
// reads the answer. s3.h is the client that also sends.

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

// S3Metadata is user metadata, x-amz-meta-<name> on the wire. Names are
// lowercase ASCII; S3 keeps them that way.
typedef struct S3Metadata {
    const HttpHeader *items;
    size_t count;
} S3Metadata;

// S3Object describes a stored object. A listing fills the key, size, etag
// and last_modified_ns; s3_head and s3_get also the content type and metadata.
typedef struct S3Object {
    String key;
    int64_t size;
    // etag is without its quotes. It is the MD5 of the content only for a
    // single-part upload without server-side encryption by KMS.
    String etag;
    int64_t last_modified_ns;
    String content_type;
    S3Metadata metadata;
} S3Object;

typedef struct S3ObjectList {
    S3Object *items;
    size_t count;
    size_t capacity;
} S3ObjectList;

typedef struct S3ListOptions {
    // prefix limits the listing to keys that start with it.
    String prefix;
    // delimiter, usually "/", gathers the keys below it into prefixes; empty lists every key.
    String delimiter;
    // continuation_token is the previous page's next_token; empty for the first page.
    String continuation_token;
} S3ListOptions;

typedef struct S3ListPage {
    S3ObjectList objects;
    // prefixes are the folders directly below the prefix, each ending in the delimiter.
    StringList prefixes;
    // next_token is empty on the last page.
    String next_token;
} S3ListPage;

// s3_list_request is the ListObjectsV2 request for one page.
S3Request s3_list_request(Arena *arena, const S3ListOptions *options);
// s3_read_list reads its answer. A body that is not that answer is ERR_PARSE.
[[nodiscard]] Error s3_read_list(Arena *arena, String body, S3ListPage *page, Err *err);

typedef struct S3Bucket {
    String name;
    int64_t created_ns;
} S3Bucket;

typedef struct S3BucketList {
    S3Bucket *items;
    size_t count;
    size_t capacity;
} S3BucketList;

// s3_read_buckets reads the answer to a GET with neither bucket nor key. A
// body that is not that answer is ERR_PARSE.
[[nodiscard]] Error s3_read_buckets(Arena *arena, String body, S3BucketList *buckets, Err *err);

// S3Failure is S3's own account of an error, such as code NoSuchKey.
typedef struct S3Failure {
    String code;
    String message;
} S3Failure;

// s3_read_failure reads the body of an error status and reports whether it
// held a code; the answer to a HEAD never does.
bool s3_read_failure(Arena *arena, String body, S3Failure *failure);
