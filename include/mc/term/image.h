#pragma once

#include "mc/core/error.h"
#include "mc/text/str.h"

// Pictures on terminals that speak the kitty graphics protocol, such as
// kitty, Ghostty, WezTerm and Rex, or iTerm2's, for image_show_iterm2. Other
// terminals ignore them.

// ImagePlacement names a picture and the cells it fills, right and down from
// the cursor. Showing a picture with the id and placement of one on screen
// replaces it, which is how an animation shows its next frame.
typedef struct ImagePlacement {
    uint32_t id;        // 1 or more
    uint32_t placement; // 1 or more
    // The cells the picture is scaled to fill. Given only one, the terminal
    // keeps the picture's aspect; given neither, its own size in pixels.
    int columns;
    int rows;
    // z orders pictures and text: below 0 the picture is under the text, and
    // at IMAGE_UNDER_BACKGROUNDS or below under the cells' backgrounds too.
    // 0, the default, is over the text.
    int z;
} ImagePlacement;

enum { IMAGE_UNDER_BACKGROUNDS = -1073741825 };

// image_show_rgb writes to *escapes, in arena, the escape sequences that send
// width by height pixels, three bytes each in rows from the top, compressed
// with zlib, and show them at the cursor without moving it. The terminal sends
// no reply. pixels must hold width * height * 3 bytes; more than zlib takes at
// once is ERR_UNSUPPORTED.
[[nodiscard]] Error image_show_rgb(Arena *arena, String pixels, int width, int height, ImagePlacement placement,
                                   String *escapes, Err *err);

// image_delete is the escape sequence, in arena, that takes picture id off
// the screen and frees its pixels.
String image_delete(Arena *arena, uint32_t id);
// image_hide is the escape sequence, in arena, that takes picture id off the
// screen but keeps its pixels for image_place.
String image_hide(Arena *arena, uint32_t id);

// image_send_png is the escape sequences, in arena, that send a PNG file as
// picture id without showing it. The terminal sends no reply.
String image_send_png(Arena *arena, uint32_t id, String png);
// image_place is the escape sequence, in arena, that shows the height rows of
// pixels from top of a picture sent before, at the cursor without moving it.
// Placing a picture again moves it, and a part of it shows one that is
// scrolled partly out of view.
String image_place(Arena *arena, ImagePlacement placement, int top, int height);

// image_show_iterm2 is the escape sequence, in arena, that shows an image
// file of any format iTerm2 reads in columns by rows cells at the cursor,
// keeping its aspect. It has no id: what is written over it erases it.
String image_show_iterm2(Arena *arena, String file, int columns, int rows);
