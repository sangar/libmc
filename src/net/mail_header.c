#include "mail_header.h"

#include "mc/core/base.h"

// is_field says whether line begins a field: a name of printable characters
// other than the colon, then the colon, with whitespace allowed before it.
static bool is_field(String line)
{
    size_t colon = 0;
    if (!str_find_char(line, ':', &colon) || colon == 0) {
        return false;
    }
    String name = str_trim(str_slice(line, 0, colon));
    for (size_t i = 0; i < name.len; i++) {
        if (name.data[i] <= ' ' || name.data[i] > '~') {
            return false;
        }
    }
    return name.len > 0 && line.data[0] != ' ' && line.data[0] != '\t';
}

static size_t line_end(String content, size_t start)
{
    size_t end = content.len - start;
    unused(str_find(str_slice(content, start, content.len), S("\r\n"), &end));
    return start + end + (start + end < content.len ? 2 : 0);
}

StringList mail_header_fields(Arena *arena, String content, size_t *body_start)
{
    StringList fields = { 0 };
    size_t at = 0;
    while (at < content.len) {
        size_t end = line_end(content, at);
        if (!is_field(str_slice(content, at, end))) {
            *body_start = str_starts_with(str_slice(content, at, content.len), S("\r\n")) ? at + 2 : at;
            return fields;
        }
        while (end < content.len && (content.data[end] == ' ' || content.data[end] == '\t')) {
            end = line_end(content, end);
        }
        strlist_push(arena, &fields, str_slice(content, at, end));
        at = end;
    }
    *body_start = content.len;
    return fields;
}

String mail_header_name(String field)
{
    size_t colon = 0;
    return str_find_char(field, ':', &colon) ? str_trim(str_slice(field, 0, colon)) : S("");
}

String mail_header_value(String field)
{
    size_t colon = field.len;
    unused(str_find_char(field, ':', &colon));
    return str_slice(field, colon < field.len ? colon + 1 : field.len, field.len);
}
