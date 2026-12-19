#include "mc/term/image.h"

#include <assert.h>

#include "mc/encoding/base64.h"
#include "mc/encoding/gzip.h"

// The protocol takes at most 4096 bytes of base64 in one escape sequence; a
// picture larger than that is sent in chunks, each but the last with m=1.
enum { CHUNK_BYTES = 4096, CHUNK_OVERHEAD = 16, HEADER_BYTES = 128, FASTEST = 1 };

// append_chunks writes what controls start, ESC _ G and its keys, with encoded in as
// many sequences as it takes.
static void append_chunks(StringBuilder *out, String controls, String encoded)
{
    str_builder_append(out, controls);
    for (size_t start = 0; start < encoded.len; start += CHUNK_BYTES) {
        size_t end = min_size(start + CHUNK_BYTES, encoded.len);
        str_builder_append(out, start == 0 ? S(",") : S("\x1b_G"));
        str_builder_append_format(out, "m=%d;", end < encoded.len ? 1 : 0);
        str_builder_append(out, str_slice(encoded, start, end));
        str_builder_append(out, S("\x1b\\"));
    }
}

static StringBuilder chunks_builder(Arena *arena, String encoded)
{
    size_t chunks = (encoded.len + CHUNK_BYTES - 1) / CHUNK_BYTES;
    return str_builder_create(arena, encoded.len + chunks * CHUNK_OVERHEAD + HEADER_BYTES);
}

static void append_cells(StringBuilder *out, ImagePlacement placement)
{
    if (placement.columns > 0) {
        str_builder_append_format(out, ",c=%d", placement.columns);
    }
    if (placement.rows > 0) {
        str_builder_append_format(out, ",r=%d", placement.rows);
    }
    if (placement.z != 0) {
        str_builder_append_format(out, ",z=%d", placement.z);
    }
}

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
    StringBuilder controls = str_builder_create(arena, HEADER_BYTES);
    str_builder_append_format(&controls, "\x1b_Ga=T,f=24,o=z,s=%d,v=%d,i=%u,p=%u,C=1,q=2", width, height,
                              (unsigned)placement.id, (unsigned)placement.placement);
    append_cells(&controls, placement);
    String encoded = base64_encode(arena, compressed, BASE64_STANDARD);
    StringBuilder out = chunks_builder(arena, encoded);
    append_chunks(&out, str_builder_finish(&controls), encoded);
    *escapes = str_builder_finish(&out);
    return ERR_OK;
}

String image_send_png(Arena *arena, uint32_t id, String png)
{
    assert(id > 0 && png.len > 0);
    String encoded = base64_encode(arena, png, BASE64_STANDARD);
    StringBuilder out = chunks_builder(arena, encoded);
    append_chunks(&out, str_format(arena, "\x1b_Ga=t,f=100,i=%u,q=2", (unsigned)id), encoded);
    return str_builder_finish(&out);
}

String image_place(Arena *arena, ImagePlacement placement, int top, int height)
{
    assert(placement.id > 0 && placement.placement > 0 && top >= 0 && height > 0);
    StringBuilder out = str_builder_create(arena, HEADER_BYTES);
    str_builder_append_format(&out, "\x1b_Ga=p,i=%u,p=%u", (unsigned)placement.id, (unsigned)placement.placement);
    append_cells(&out, placement);
    str_builder_append_format(&out, ",y=%d,h=%d,C=1,q=2\x1b\\", top, height);
    return str_builder_finish(&out);
}

String image_hide(Arena *arena, uint32_t id)
{
    return str_format(arena, "\x1b_Ga=d,d=i,i=%u,q=2\x1b\\", (unsigned)id);
}

String image_show_iterm2(Arena *arena, String file, int columns, int rows)
{
    assert(columns > 0 && rows > 0);
    String encoded = base64_encode(arena, file, BASE64_STANDARD);
    StringBuilder out = str_builder_create(arena, encoded.len + HEADER_BYTES);
    str_builder_append_format(&out, "\x1b]1337;File=inline=1;size=%zu;width=%d;height=%d;preserveAspectRatio=1:", file.len,
                              columns, rows);
    str_builder_append(&out, encoded);
    str_builder_append_char(&out, '\a');
    return str_builder_finish(&out);
}

String image_delete(Arena *arena, uint32_t id)
{
    StringBuilder out = str_builder_create(arena, 32);
    str_builder_append_format(&out, "\x1b_Ga=d,d=I,i=%u,q=2\x1b\\", (unsigned)id);
    return str_builder_finish(&out);
}
