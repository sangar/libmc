#include "mc/term/ease.h"

#include <math.h>

static const float TAU = 6.2831853f;

float ease_out_cubic(float t)
{
    t = t < 0.0f ? 0.0f : t > 1.0f ? 1.0f : t;
    float rest = 1.0f - t;
    return 1.0f - rest * rest * rest;
}

float ease_wave(int64_t elapsed_ms, int64_t period_ms, float phase)
{
    float t = (float)(elapsed_ms % period_ms) / (float)period_ms;
    return 0.5f + 0.5f * sinf((t - phase) * TAU);
}
