#pragma once

#include <stddef.h>
#include <stdlib.h>

// Expat includes this header by name when HAVE_ARC4RANDOM_BUF is set. The
// pinned copy leaves out Expat's own, along with its other systems' sources.
static inline void writeRandomBytes_arc4random_buf(void *target, size_t count)
{
    arc4random_buf(target, count);
}
