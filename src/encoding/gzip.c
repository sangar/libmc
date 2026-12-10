#include "mc/encoding/gzip.h"

#include <limits.h>
#include <string.h>
#include <zlib.h>

// zlib picks the format from the window bits: 15 is zlib's own, 16 more is gzip's.
enum { ZLIB_WINDOW_BITS = 15, GZIP_WINDOW_BITS = 15 + 16, CHUNK_BYTES = 16384, HEADER_SLACK = 64 };

// compress_stream writes data in the format window_bits picks, with comment in
// gzip's header when it is not empty. format names it in errors.
[[nodiscard]] static Error compress_stream(Arena *arena, const char *format, int window_bits, String data, int level,
                                           String comment, String *compressed, Err *err)
{
    if (data.len > UINT_MAX) {
        return err_set(err, ERR_UNSUPPORTED, "%s: %zu bytes is more than zlib takes at once", format, data.len);
    }
    z_stream stream = { 0 };
    if (deflateInit2(&stream, level == 0 ? Z_DEFAULT_COMPRESSION : level, Z_DEFLATED, window_bits, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK) {
        return err_set(err, ERR_OUT_OF_MEMORY, "%s: cannot start zlib", format);
    }
    gz_header header = { .comment = (Bytef *)str_copy(arena, comment).data };
    int status = comment.len > 0 ? deflateSetHeader(&stream, &header) : Z_OK;
    size_t capacity = deflateBound(&stream, (uLong)data.len) + comment.len + HEADER_SLACK;
    char *out = arena_push(arena, capacity);
    stream.next_in = (Bytef *)data.data;
    stream.avail_in = (uInt)data.len;
    stream.next_out = (Bytef *)out;
    stream.avail_out = (uInt)capacity;
    if (status == Z_OK) {
        status = deflate(&stream, Z_FINISH);
    }
    size_t written = stream.total_out;
    deflateEnd(&stream);
    if (status != Z_STREAM_END) {
        return err_set(err, ERR_PLATFORM, "%s: zlib could not compress (%d)", format, status);
    }
    *compressed = (String){ out, written };
    return ERR_OK;
}

[[nodiscard]] static Error decompress_stream(Arena *arena, const char *format, int window_bits, String data,
                                             size_t max_bytes, String *decompressed, Err *err)
{
    if (data.len > UINT_MAX) {
        return err_set(err, ERR_UNSUPPORTED, "%s: %zu bytes is more than zlib takes at once", format, data.len);
    }
    z_stream stream = { 0 };
    if (inflateInit2(&stream, window_bits) != Z_OK) {
        return err_set(err, ERR_OUT_OF_MEMORY, "%s: cannot start zlib", format);
    }
    stream.next_in = (Bytef *)data.data;
    stream.avail_in = (uInt)data.len;
    StringBuilder out = str_builder_create(arena, CHUNK_BYTES);
    unsigned char chunk[CHUNK_BYTES];
    int status = Z_OK;
    Error e = ERR_OK;
    while (e == ERR_OK && status != Z_STREAM_END) {
        stream.next_out = chunk;
        stream.avail_out = sizeof chunk;
        status = inflate(&stream, Z_NO_FLUSH);
        size_t produced = sizeof chunk - stream.avail_out;
        if (status != Z_OK && status != Z_STREAM_END) {
            e = err_set(err, ERR_PARSE, "%s: not a whole %s stream (%d)", format, format, status);
        } else if (out.len + produced > max_bytes) {
            e = err_set(err, ERR_UNSUPPORTED, "%s: more than %zu bytes once decompressed", format, max_bytes);
        } else {
            str_builder_append(&out, (String){ (const char *)chunk, produced });
        }
    }
    if (e == ERR_OK && stream.avail_in != 0) {
        e = err_set(err, ERR_PARSE, "%s: %u bytes after the %s stream", format, stream.avail_in, format);
    }
    inflateEnd(&stream);
    if (e == ERR_OK) {
        *decompressed = str_builder_finish(&out);
    }
    return e;
}

Error gzip_compress(Arena *arena, String data, const GzipOptions *options, String *compressed, Err *err)
{
    GzipOptions chosen = options != nullptr ? *options : (GzipOptions){ 0 };
    bool comment_has_nul = chosen.comment.len > 0 && memchr(chosen.comment.data, '\0', chosen.comment.len) != nullptr;
    if (chosen.level < 0 || chosen.level > 9 || comment_has_nul) {
        return err_set(err, ERR_INVALID_ARGUMENT, "gzip: a level outside 0 to 9 or a comment holding a NUL");
    }
    return compress_stream(arena, "gzip", GZIP_WINDOW_BITS, data, chosen.level, chosen.comment, compressed, err);
}

Error gzip_decompress(Arena *arena, String data, size_t max_bytes, String *decompressed, Err *err)
{
    return decompress_stream(arena, "gzip", GZIP_WINDOW_BITS, data, max_bytes, decompressed, err);
}

Error zlib_compress(Arena *arena, String data, int level, String *compressed, Err *err)
{
    if (level < 0 || level > 9) {
        return err_set(err, ERR_INVALID_ARGUMENT, "zlib: level %d is outside 0 to 9", level);
    }
    return compress_stream(arena, "zlib", ZLIB_WINDOW_BITS, data, level, (String){ 0 }, compressed, err);
}

Error zlib_decompress(Arena *arena, String data, size_t max_bytes, String *decompressed, Err *err)
{
    return decompress_stream(arena, "zlib", ZLIB_WINDOW_BITS, data, max_bytes, decompressed, err);
}
