#pragma once

#include "mc/core/error.h"
#include "mc/text/str.h"

// gzip (RFC 1952) on zlib, as HTTP's Content-Encoding: gzip carries it, and
// zlib's own format (RFC 1950), as PNG and the kitty graphics protocol carry it.

typedef struct GzipOptions {
    int level; // 1, fastest, to 9, smallest; 0 is zlib's default, 6
    // comment goes in the header's comment field, which decoders skip; a
    // server can pad responses with it against compression side channels
    // such as BREACH. It may not hold a NUL.
    String comment;
} GzipOptions;

// gzip_compress writes data as one gzip member in arena; options may be
// nullptr. A comment holding a NUL, or a level outside 0 to 9, is
// ERR_INVALID_ARGUMENT.
[[nodiscard]] Error gzip_compress(Arena *arena, String data, const GzipOptions *options, String *compressed, Err *err);

// gzip_decompress reads one gzip member, with nothing after it, into arena.
// Data that is not gzip, is truncated or fails its check is ERR_PARSE; more
// than max_bytes once decompressed is ERR_UNSUPPORTED, which bounds what a
// small malicious input can make it hold.
[[nodiscard]] Error gzip_decompress(Arena *arena, String data, size_t max_bytes, String *decompressed, Err *err);

// zlib_compress writes data as one zlib stream in arena, at level 1, fastest,
// to 9, smallest, or 0 for zlib's default, 6. Another level is
// ERR_INVALID_ARGUMENT.
[[nodiscard]] Error zlib_compress(Arena *arena, String data, int level, String *compressed, Err *err);

// zlib_decompress reads one zlib stream, with nothing after it, into arena,
// and fails as gzip_decompress does.
[[nodiscard]] Error zlib_decompress(Arena *arena, String data, size_t max_bytes, String *decompressed, Err *err);
