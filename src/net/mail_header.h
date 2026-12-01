#pragma once

#include "mc/core/arena.h"
#include "mc/text/str.h"

// mail_header_fields splits content, a message whose lines end in CRLF, into the
// fields of its header as they came, each with its folds and final CRLF,
// and says where its body begins. The header ends at the first line that is
// neither a field nor a folded continuation, which is the body's first line,
// or at an empty line, which the body follows.
StringList mail_header_fields(Arena *arena, String content, size_t *body_start);

// mail_header_name is field's name without the whitespace before its colon.
String mail_header_name(String field);
// mail_header_value is field's value: what follows its colon, folds and all.
String mail_header_value(String field);
