#pragma once

#include <stdint.h>

#include "mc/text/str.h"

// ColorDepth is how many colours the output shows. COLOR_DEPTH_NONE is plain
// text without any escape sequence, for pipes, files and NO_COLOR.
typedef enum ColorDepth { COLOR_DEPTH_NONE, COLOR_DEPTH_16, COLOR_DEPTH_256, COLOR_DEPTH_TRUE } ColorDepth;

typedef struct Rgb {
    uint8_t r;
    uint8_t g;
    uint8_t b;
} Rgb;

// Gradient runs from start at 0 through middle at 0.5 to end at 1.
typedef struct Gradient {
    Rgb start;
    Rgb middle;
    Rgb end;
} Gradient;

Rgb rgb_hex(uint32_t hex);
bool rgb_equal(Rgb a, Rgb b);
// rgb_scale multiplies each channel by factor, clamped to 0..255.
Rgb rgb_scale(Rgb color, double factor);
// rgb_mix is a at 0 and b at 1; t is clamped to that range.
Rgb rgb_mix(Rgb a, Rgb b, double t);
// rgb_mix_oklab is rgb_mix through OKLab, so the middle looks halfway
// between a and b instead of darker or greyer.
Rgb rgb_mix_oklab(Rgb a, Rgb b, double t);
Rgb gradient_at(Gradient gradient, double t);
// gradient_of is the gradient from start to end through their mix.
Gradient gradient_of(Rgb start, Rgb end);
// rgb_parse reads "#rrggbb", "#rgb", or an xterm colour number from 0 to 255.
bool rgb_parse(String text, Rgb *color);

// The xterm 256-colour palette: 16 system colours, a 6x6x6 cube, 24 greys.
Rgb xterm_to_rgb(uint8_t index);
// rgb_to_xterm is the nearest colour of the cube or the grey ramp.
uint8_t rgb_to_xterm(Rgb color);
// rgb_to_ansi16 is the nearest of the 16 system colours, as xterm draws them.
uint8_t rgb_to_ansi16(Rgb color);
// rgb_dither is the colour to put at cell (x, y) so that a gradient at
// 256 colours alternates the two palette colours around color in a 4x4
// ordered pattern instead of banding. At 256 it returns a palette colour;
// at other depths it returns color, which 16 colours show as the nearest.
Rgb rgb_dither(Rgb color, ColorDepth depth, int x, int y);
