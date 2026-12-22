#pragma once

#include "mc/core/arena.h"
#include "mc/text/str.h"

// Pieces of S3's answers that the client reads besides the replies s3_request.h covers.

// s3_xml_find returns the text of the first element called name in body, or "" when the body is not XML or lacks it.
String s3_xml_find(Arena *arena, String body, String name);
// s3_strip_quotes takes the quotes off an ETag.
String s3_strip_quotes(String s);
// s3_http_date reads Wed, 13 Mar 2024 10:00:00 GMT, as Last-Modified carries it, as Unix nanoseconds; 0 when it is not that.
int64_t s3_http_date(Arena *arena, String s);
