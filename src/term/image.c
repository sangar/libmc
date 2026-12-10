#include "mc/term/image.h"

#include <assert.h>

#include "mc/encoding/base64.h"
#include "mc/encoding/gzip.h"

// The protocol takes at most 4096 bytes of base64 in one escape sequence; a
// picture larger than that is sent in chunks, each but the last with m=1.
enum { CHUNK_BYTES = 4096, CHUNK_OVERHEAD = 16, HEADER_BYTES = 128, FASTEST = 1 };

Error image_show_rgb(Arena *arena, String pixels, int width, int height, ImagePlacement placement, String *escapes,
                     Err *err)
{
    assert(width > 0 && height > 0 && placement.id > 0 && placement.placement > 0);
    assert(pixels.len == (size_t)width * (size_t)height * 3);
    String compressed = { 0 };
    Error e = zlib_compress(arena, pixels, FASTEST, &compressed, err);
    if (e != ERR_OK) {
        return e;
    }
    String encoded = base64_encode(arena, compressed, BASE64_STANDARD);
    size_t chunks = (encoded.len + CHUNK_BYTES - 1) / CHUNK_BYTES;
    StringBuilder out = str_builder_create(arena, encoded.len + chunks * CHUNK_OVERHEAD + HEADER_BYTES);
    str_builder_append_format(&out, "\x1b_Ga=T,f=24,o=z,s=%d,v=%d,i=%u,p=%u,C=1,q=2", width, height,
                              (unsigned)placement.id, (unsigned)placement.placement);
    if (placement.columns > 0) {
        str_builder_append_format(&out, ",c=%d", placement.columns);
    }
    if (placement.rows > 0) {
        str_builder_append_format(&out, ",r=%d", placement.rows);
    }
    for (size_t start = 0; start < encoded.len; start += CHUNK_BYTES) {
        size_t end = min_size(start + CHUNK_BYTES, encoded.len);
        str_builder_append(&out, start == 0 ? S(",") : S("\x1b_G"));
        str_builder_append_format(&out, "m=%d;", end < encoded.len ? 1 : 0);
        str_builder_append(&out, str_slice(encoded, start, end));
        str_builder_append(&out, S("\x1b\\"));
    }
    *escapes = str_builder_finish(&out);
    return ERR_OK;
}

String image_delete(Arena *arena, uint32_t id)
{
    StringBuilder out = str_builder_create(arena, 32);
    str_builder_append_format(&out, "\x1b_Ga=d,d=I,i=%u,q=2\x1b\\", (unsigned)id);
    return str_builder_finish(&out);
}
