#pragma once

#include "mc/core/error.h"
#include "mc/text/str.h"

// Pictures on terminals that speak the kitty graphics protocol, such as
// kitty, Ghostty, WezTerm and Rex. Other terminals ignore them.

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
} ImagePlacement;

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
