#pragma once

#include <stdint.h>

// Easing shapes how an animated value moves over time.

// ease_out_cubic eases t from 0 to 1 out: fast at first, slowing to a stop
// at 1. t outside 0 to 1 is clamped.
float ease_out_cubic(float t);
// ease_wave runs between 0 and 1 and back once every period_ms, as a sine
// does, at elapsed_ms, shifted later by phase periods: it is 0.5 and rising
// when elapsed_ms is phase periods past a whole period. period_ms must be positive.
float ease_wave(int64_t elapsed_ms, int64_t period_ms, float phase);
