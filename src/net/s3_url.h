#pragma once

#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/net/http.h"
#include "mc/text/str.h"

// The parts of an S3 request's URL, in the canonical form its signature covers.

typedef struct S3Address {
    String scheme;
    // host is the Host header: the bucket's host name when virtual-hosted, with the port when it is not the default.
    String host;
    // host_name is host without the port.
    String host_name;
} S3Address;

// s3_address reads endpoint, scheme://host[:port][/...], and puts bucket in
// the host name unless path_style is set or bucket is empty.
[[nodiscard]] Error s3_address(Arena *arena, String endpoint, String bucket, bool path_style, S3Address *address,
                               Err *err);
// s3_canonical_path is the encoded path of key, which is empty for the bucket itself.
String s3_canonical_path(Arena *arena, String bucket, bool path_style, String key);
// s3_canonical_query encodes the parameters and sorts them.
String s3_canonical_query(Arena *arena, const HttpHeader *parameters, size_t count);
