#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mc/net/http.h"
#include "mc/text/str.h"

// The values http_server.h's server hands its HTTP/1.1, HTTP/2 and
// compression code, apart from the server so that code builds on them
// without depending on the server that drives it.

// HttpServerRequest is one complete request. Its views live in the arena the
// handler gets.
typedef struct HttpServerRequest {
    String method;
    String target; // as sent: the origin form, or "*"
    String path;   // target before any '?'
    String query;  // target after the first '?', without it
    // headers are the fields as sent, in order; trailer fields are dropped.
    const HttpHeader *headers;
    size_t header_count;
    String body; // decoded when chunked
    unsigned version_major; // 1, or 2 for HTTP/2
    unsigned version_minor; // HTTP/1.0 or HTTP/1.1; 0 for HTTP/2
} HttpServerRequest;

// HttpServerResponse comes to the handler as 200 with no headers or body. The
// server adds Date, Content-Length and Connection, and leaves the body out
// for HEAD, 204 and 304; a handler setting any of those three fields is a
// programmer error. A field name that is not a token, or a value holding CR,
// LF or NUL, makes the response a 500.
typedef struct HttpServerResponse {
    unsigned status;
    HttpHeader *headers;
    size_t header_count;
    String body;
} HttpServerResponse;

// HttpServerLimits bound what a client can make the server hold. Zero takes
// the default beside each field.
typedef struct HttpServerLimits {
    size_t max_header_bytes; // request line and fields: 8 KiB, else 431 or 414
    size_t max_body_bytes;   // 1 MiB, else 413; streamed bodies have no limit
    size_t max_connections;  // 1024; more wait in the listen backlog
    // timeout_ms bounds each wait on the client: from the connection or the
    // last response to a complete request, between bytes of a streamed body
    // on HTTP/1.1, and between bytes of a response the client is slow to
    // read: 30 s. A handler has no limit.
    int64_t timeout_ms;
    // request_timeout_ms bounds a whole request's receipt, from its first byte
    // to its last. timeout_ms resets on every byte, so a client dripping one
    // byte under it holds a connection open forever; this is the absolute cap
    // that closes it: 60 s. A handler's own time does not count against it.
    int64_t request_timeout_ms;
} HttpServerLimits;

// HttpCompression is how a server gzips responses, after Basecamp's
// Thruster: when the client accepts gzip, the response is not encoded
// already, its Content-Type is text or another kind that compresses well
// (JSON, JavaScript, XML, SVG, WebAssembly), its body is at least min_bytes
// and its status carries one, and compressing makes it smaller. It then adds
// Content-Encoding and Vary. The worker compresses after the handler.
typedef struct HttpCompression {
    size_t min_bytes; // smaller bodies go as they are
    // jitter_bytes pads each gzipped response with 1 to this many random
    // bytes, at most 254, in the gzip header, against BREACH, which reads
    // secrets from compressed sizes; 0 pads nothing.
    size_t jitter_bytes;
    // skip_credentials leaves responses to requests carrying Cookie,
    // Authorization or X-Csrf-Token uncompressed, as such responses are the
    // ones that hold secrets.
    bool skip_credentials;
} HttpCompression;
