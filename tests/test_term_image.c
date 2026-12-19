#include "test.h"

#include "mc/encoding/base64.h"
#include "mc/encoding/gzip.h"
#include "mc/term/image.h"

// noise is bytes that do not compress, so that a picture of them takes several escape sequences.
static String noise(Arena *arena, size_t len)
{
    char *bytes = arena_push(arena, len);
    uint32_t state = 2463534242u;
    for (size_t i = 0; i < len; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        bytes[i] = (char)(state & 0xff);
    }
    return (String){ bytes, len };
}

static void image_sends_compressed_pixels_in_chunks(Test *test)
{
    Arena *a = test->arena;
    String pixels = noise(a, 64 * 48 * 3);
    String escapes = { 0 };
    Err err = { 0 };
    ImagePlacement placement = { .id = 7, .placement = 2, .columns = 40 };
    test_check(test, image_show_rgb(a, pixels, 64, 48, placement, &escapes, &err) == ERR_OK, err.msg);
    test_check(test, str_starts_with(escapes, S("\x1b_Ga=T,f=24,o=z,s=64,v=48,i=7,p=2,C=1,q=2,c=40,m=1;")),
               "the first sequence says what the picture is and where it goes");
    // Each sequence is ESC _ G, keys, a semicolon, base64 and ESC backslash.
    StringBuilder base64 = str_builder_create(a, escapes.len);
    size_t sequences = 0;
    bool chunks_full = true;
    bool more_until_last = true;
    String rest = escapes;
    size_t end = 0;
    size_t semicolon = 0;
    while (str_find(rest, S("\x1b\\"), &end) && str_find_char(rest, ';', &semicolon)) {
        String keys = str_slice(rest, 3, semicolon);
        String data = str_slice(rest, semicolon + 1, end);
        rest = str_slice(rest, end + 2, rest.len);
        bool last = rest.len == 0;
        more_until_last = more_until_last && str_ends_with(keys, last ? S("m=0") : S("m=1"));
        chunks_full = chunks_full && (last || data.len == 4096);
        str_builder_append(&base64, data);
        sequences++;
    }
    test_check(test, sequences > 2 && rest.len == 0 && chunks_full && more_until_last,
               "4096 bytes of base64 a sequence, with m=1 on all but the last");
    String compressed = { 0 };
    String back = { 0 };
    test_check(test, base64_decode(a, str_builder_finish(&base64), BASE64_STANDARD, &compressed), "base64");
    test_check(test, zlib_decompress(a, compressed, pixels.len, &back, &err) == ERR_OK, err.msg);
    test_check_str(test, back, pixels, "the pixels come back");
}

static void image_delete_frees_the_picture(Test *test)
{
    test_check_str(test, image_delete(test->arena, 7), S("\x1b_Ga=d,d=I,i=7,q=2\x1b\\"), "by id, freeing its pixels");
}

static void image_sends_a_png_once_and_places_parts_of_it(Test *test)
{
    Arena *a = test->arena;
    String png = noise(a, 4000);
    String sent = image_send_png(a, 7, png);
    test_check(test, str_starts_with(sent, S("\x1b_Ga=t,f=100,i=7,q=2,m=1;")) && str_contains(sent, S("\x1b\\\x1b_Gm=0;")),
               "a file of more than one chunk, not shown");
    ImagePlacement placement = { .id = 7, .placement = 1, .columns = 30, .rows = 4 };
    test_check_str(test, image_place(a, placement, 96, 48), S("\x1b_Ga=p,i=7,p=1,c=30,r=4,y=96,h=48,C=1,q=2\x1b\\"),
                   "48 rows of its pixels in 4 rows of cells");
    test_check_str(test, image_hide(a, 7), S("\x1b_Ga=d,d=i,i=7,q=2\x1b\\"), "hiding keeps its pixels");
    placement.z = IMAGE_UNDER_BACKGROUNDS;
    test_check_str(test, image_place(a, placement, 0, 48),
                   S("\x1b_Ga=p,i=7,p=1,c=30,r=4,z=-1073741825,y=0,h=48,C=1,q=2\x1b\\"),
                   "under the text and the cells' backgrounds");
}

static void image_shows_a_file_in_iterm2(Test *test)
{
    test_check_str(test, image_show_iterm2(test->arena, S("GIF89a"), 10, 5),
                   S("\x1b]1337;File=inline=1;size=6;width=10;height=5;preserveAspectRatio=1:R0lGODlh\a"),
                   "its size in bytes and cells, and its content");
}

const TestCase TERM_IMAGE_TESTS[] = {
    { "image_sends_a_png_once_and_places_parts_of_it", image_sends_a_png_once_and_places_parts_of_it },
    { "image_shows_a_file_in_iterm2", image_shows_a_file_in_iterm2 },
    { "image_sends_compressed_pixels_in_chunks", image_sends_compressed_pixels_in_chunks },
    { "image_delete_frees_the_picture", image_delete_frees_the_picture },
    { nullptr, nullptr },
};
