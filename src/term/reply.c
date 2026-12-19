#include "mc/term/reply.h"

#include <string.h>

// hex_channel reads one to four hex digits, where all F is full, as XParseColor does.
static bool hex_channel(String digits, uint8_t *channel)
{
    if (digits.len == 0 || digits.len > 4) {
        return false;
    }
    unsigned value = 0;
    for (size_t i = 0; i < digits.len; i++) {
        char c = digits.data[i];
        bool decimal = c >= '0' && c <= '9';
        char lower = (char)(c | 0x20);
        if (!decimal && (lower < 'a' || lower > 'f')) {
            return false;
        }
        value = value * 16 + (unsigned)(decimal ? c - '0' : lower - 'a' + 10);
    }
    unsigned full = (1u << (4 * digits.len)) - 1;
    *channel = (uint8_t)((value * 255 + full / 2) / full);
    return true;
}

// parse_color reads "rgb:r/g/b", or "rgba:r/g/b/a" without its alpha.
static bool parse_color(String text, Rgb *color)
{
    String kind;
    String rest;
    if (!str_cut(text, ':', &kind, &rest) || (!str_equal(kind, S("rgb")) && !str_equal(kind, S("rgba")))) {
        return false;
    }
    String red;
    String green;
    String blue;
    String alpha;
    if (!str_cut(rest, '/', &red, &rest) || !str_cut(rest, '/', &green, &rest)) {
        return false;
    }
    str_cut(rest, '/', &blue, &alpha);
    return hex_channel(red, &color->r) && hex_channel(green, &color->g) && hex_channel(blue, &color->b);
}

static bool string_ended(String raw)
{
    return str_ends_with(raw, S("\a")) || str_ends_with(raw, S("\x1b\\"));
}

// DECRPM answers 1 for a mode that is set and 2 for one that is reset; 0 is
// a mode the terminal does not know.
static bool parse_reply(String text, Reply *reply)
{
    if (str_starts_with(text, S("\x1b[?2026;"))) {
        *reply = (Reply){ .kind = REPLY_SYNC,
                          .sync = str_equal(text, S("\x1b[?2026;1$y")) || str_equal(text, S("\x1b[?2026;2$y")) };
        return str_ends_with(text, S("$y"));
    }
    // kitty answers its graphics question with OK, or an error code and message.
    if (str_starts_with(text, S("\x1b_Gi=31;")) && string_ended(text)) {
        String message = str_trim_suffix(str_trim_suffix(str_slice(text, 8, text.len), S("\a")), S("\x1b\\"));
        *reply = (Reply){ .kind = REPLY_GRAPHICS, .graphics = str_equal(message, S("OK")) };
        return true;
    }
    if (str_starts_with(text, S("\x1b]11;")) && string_ended(text)) {
        String color = str_trim_suffix(str_trim_suffix(str_slice(text, 5, text.len), S("\a")), S("\x1b\\"));
        *reply = (Reply){ .kind = REPLY_BACKGROUND };
        return parse_color(color, &reply->background);
    }
    return false;
}

bool reply_read(ReplyReader *reader, Event event, Reply *reply)
{
    bool first = !reader->continues;
    if (first) {
        reader->len = 0;
    }
    reader->continues = first ? input_string_continues(event) : !string_ended(event.raw);
    // A string too long to be a known reply is skipped to its end.
    size_t fits = min_size(event.raw.len, REPLY_READER_BYTES - reader->len);
    memcpy(reader->bytes + reader->len, event.raw.data, fits);
    reader->len += fits;
    return !reader->continues && fits == event.raw.len &&
           parse_reply((String){ reader->bytes, reader->len }, reply);
}
