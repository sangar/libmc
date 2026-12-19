#include "mc/term/input.h"

#include <string.h>

#include "mc/text/utf8.h"

enum { ESC = 0x1b, DEL = 0x7f, BEL = 0x07, PARAM_LIMIT = 4 };

static const String PASTE_START = { "\x1b[200~", 6 };
static const String PASTE_END = { "\x1b[201~", 6 };

static Event plain(Key key, String raw)
{
    return (Event) { .key = key, .raw = raw };
}

// CSI parameters: up to PARAM_LIMIT numbers separated by ';', 0 when empty.
// A parameter may have sub-parameters after ':', as the kitty keyboard
// protocol writes a key's shifted form and an event's phase.
typedef struct {
    int values[PARAM_LIMIT];
    int second[PARAM_LIMIT]; // the first sub-parameter, 0 when absent
    int third[PARAM_LIMIT];  // the second sub-parameter
    size_t count;
    char marker; // a leading '<', '=', '>' or '?'; SGR mouse reports have '<'
} Params;

static Params parse_params(String text)
{
    Params params = { 0 };
    size_t start = 0;
    if (text.len > 0 && text.data[0] >= '<' && text.data[0] <= '?') {
        params.marker = text.data[0];
        start = 1;
    }
    params.count = 1;
    size_t sub = 0;
    for (size_t i = start; i < text.len; i++) {
        char c = text.data[i];
        if (c == ';' && params.count < PARAM_LIMIT) {
            params.count++;
            sub = 0;
        } else if (c == ':') {
            sub++;
        } else if (c >= '0' && c <= '9' && sub < 3) {
            int *fields[] = { params.values, params.second, params.third };
            int *value = &fields[sub][params.count - 1];
            *value = *value < 10000000 ? *value * 10 + (c - '0') : *value;
        }
    }
    return params;
}

static Event mouse_event(Params params, char final, String raw)
{
    Event event = plain(KEY_MOUSE, raw);
    int code = params.values[0];
    event.x = params.values[1] - 1;
    event.y = params.values[2] - 1;
    event.ctrl = (code & 16) != 0;
    event.alt = (code & 8) != 0;
    event.mouse_button = code & 3;
    if ((code & 64) != 0) {
        event.mouse = (code & 1) != 0 ? MOUSE_WHEEL_DOWN : MOUSE_WHEEL_UP;
    } else if ((code & 32) != 0) {
        event.mouse = MOUSE_DRAG;
    } else {
        event.mouse = final == 'M' ? MOUSE_PRESS : MOUSE_RELEASE;
    }
    return event;
}

static Key tilde_key(int number)
{
    switch (number) {
    case 1:
    case 7:
        return KEY_HOME;
    case 2:
        return KEY_INSERT;
    case 3:
        return KEY_DELETE;
    case 4:
    case 8:
        return KEY_END;
    case 5:
        return KEY_PAGE_UP;
    case 6:
        return KEY_PAGE_DOWN;
    default:
        return KEY_UNKNOWN;
    }
}

static Key letter_key(char final)
{
    switch (final) {
    case 'A':
        return KEY_UP;
    case 'B':
        return KEY_DOWN;
    case 'C':
        return KEY_RIGHT;
    case 'D':
        return KEY_LEFT;
    case 'H':
        return KEY_HOME;
    case 'F':
        return KEY_END;
    case 'Z':
        return KEY_BACKTAB;
    default:
        return KEY_UNKNOWN;
    }
}

enum {
    KITTY_LEFT_SHIFT = 57441,
    KITTY_LEFT_CTRL = 57442,
    KITTY_LEFT_ALT = 57443,
    KITTY_RIGHT_SHIFT = 57447,
    KITTY_RIGHT_CTRL = 57448,
    KITTY_RIGHT_ALT = 57449,
    KITTY_KEYPAD_0 = 57399,
    KITTY_KEYPAD_ENTER = 57414,
    KITTY_KEYPAD_LEFT = 57417,
    KITTY_KEYPAD_DELETE = 57426,
    KITTY_PRIVATE_FIRST = 57344, // Unicode's private use area holds the other functional keys.
    KITTY_PRIVATE_LAST = 63743,
};

// The keypad's keys from 0 on, as KITTY_KEYPAD_0 numbers them: the text of
// those that type, or the key of those that move, from KITTY_KEYPAD_LEFT.
static const char KEYPAD_TEXT[] = "0123456789./*-+";
static const Key KEYPAD_KEYS[] = { KEY_LEFT, KEY_RIGHT, KEY_UP, KEY_DOWN, KEY_PAGE_UP,
                                   KEY_PAGE_DOWN, KEY_HOME, KEY_END, KEY_INSERT, KEY_DELETE };

// A kitty protocol key: CSI code[:shifted[:base layout]] ; modifiers[:phase]
// ; text u, where text is the codepoint the key types, if any.
static Event kitty_key(Params params, int modifiers, String raw)
{
    int code = params.values[0];
    if (code >= KITTY_KEYPAD_0 && code < KITTY_KEYPAD_0 + (int)sizeof KEYPAD_TEXT - 1) {
        code = KEYPAD_TEXT[code - KITTY_KEYPAD_0];
    } else if (code >= KITTY_KEYPAD_LEFT && code <= KITTY_KEYPAD_DELETE) {
        return plain(KEYPAD_KEYS[code - KITTY_KEYPAD_LEFT], raw);
    }
    switch (code) {
    case 27:
        return plain(KEY_ESCAPE, raw);
    case 13:
    case KITTY_KEYPAD_ENTER:
        return plain(KEY_ENTER, raw);
    case 9:
        return plain((modifiers & 1) != 0 ? KEY_BACKTAB : KEY_TAB, raw);
    case 127:
        return plain(KEY_BACKSPACE, raw);
    case KITTY_LEFT_SHIFT:
    case KITTY_RIGHT_SHIFT:
        return plain(KEY_SHIFT, raw);
    case KITTY_LEFT_CTRL:
    case KITTY_RIGHT_CTRL:
        return plain(KEY_CTRL, raw);
    case KITTY_LEFT_ALT:
    case KITTY_RIGHT_ALT:
        return plain(KEY_ALT, raw);
    default:
        break;
    }
    if (code < 0x20 || code > 0x10ffff || (code >= KITTY_PRIVATE_FIRST && code <= KITTY_PRIVATE_LAST)) {
        return plain(KEY_UNKNOWN, raw);
    }
    Event event = plain(KEY_CHAR, raw);
    event.base = (uint32_t)code;
    // A control key is the key the layout puts there, as the legacy byte is;
    // other keys are what they type, which caps lock and shift change.
    int typed = params.count > 2 && params.values[2] >= 0x20 ? params.values[2]
              : (modifiers & 1) != 0 && params.second[0] > 0 ? params.second[0]
                                                            : code;
    event.codepoint = (uint32_t)((modifiers & 4) != 0 ? (params.third[0] > 0 ? params.third[0] : code) : typed);
    return event;
}

static Event csi_event(String body, char final, String raw)
{
    if (raw.data[1] == '[' && !body.len && (final == 'I' || final == 'O')) {
        return plain(final == 'I' ? KEY_FOCUS_IN : KEY_FOCUS_OUT, raw);
    }
    Params params = parse_params(body);
    if (params.marker == '<' && (final == 'M' || final == 'm')) {
        return mouse_event(params, final, raw);
    }
    if (params.marker) {
        return plain(KEY_UNKNOWN, raw);
    }
    // A second parameter is 1 plus the modifier bits: 1 shift, 2 alt, 4 ctrl;
    // the kitty protocol adds the phase: 1 press, 2 repeat, 3 release.
    int modifiers = params.count > 1 && params.values[1] > 0 ? params.values[1] - 1 : 0;
    Event event = final == 'u' ? kitty_key(params, modifiers, raw)
                               : plain(final == '~' ? tilde_key(params.values[0]) : letter_key(final), raw);
    event.alt = (modifiers & 2) != 0;
    event.ctrl = (modifiers & 4) != 0;
    event.phase = params.second[1] == 2 ? KEY_REPEAT : params.second[1] == 3 ? KEY_RELEASE : KEY_PRESS;
    return event;
}

static bool decode_paste(String bytes, bool complete, Event *event, size_t *used)
{
    size_t end;
    if (!str_find(bytes, PASTE_END, &end)) {
        if (!complete) {
            return false;
        }
        end = bytes.len - PASTE_END.len;
    }
    *used = end + PASTE_END.len;
    *event = plain(KEY_PASTE, str_slice(bytes, 0, *used));
    return true;
}

static bool starts_string(char second)
{
    return second == ']' || second == 'P' || second == 'X' || second == '^' || second == '_';
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

// opens_reply is whether a terminal string opening with bytes looks like a
// reply: an OSC or DCS one opens with a digit, and kitty's graphics answer,
// an APC, with G.
static bool opens_reply(String bytes)
{
    return is_digit(bytes.data[2]) || (bytes.data[1] == '_' && bytes.data[2] == 'G');
}

// decode_string decodes a terminal string, or returns false with *is_string
// cleared when bytes are an alt key instead. Only an unended string that
// opens as a reply does waits or continues, so alt-P followed by a key is
// never taken for one.
static bool decode_string(String bytes, bool complete, Event *event, size_t *used, bool *is_string)
{
    bool ended = false;
    size_t rest = input_string_rest(str_slice(bytes, 2, bytes.len), &ended);
    *is_string = ended || (bytes.len > 2 ? opens_reply(bytes) : !complete);
    if (!*is_string || (!ended && !complete)) {
        return false;
    }
    *used = 2 + rest;
    *event = plain(KEY_UNKNOWN, str_slice(bytes, 0, *used));
    return true;
}

static bool lone_escape(String bytes, Event *event, size_t *used)
{
    *used = 1;
    *event = plain(KEY_ESCAPE, str_slice(bytes, 0, 1));
    return true;
}

// decode_escape decodes what starts with ESC.
static bool decode_escape(String bytes, bool complete, Event *event, size_t *used)
{
    if (bytes.len == 1) {
        return complete && lone_escape(bytes, event, used);
    }
    char second = bytes.data[1];
    if (str_starts_with(bytes, PASTE_START)) {
        return decode_paste(bytes, complete, event, used);
    }
    if (starts_string(second)) {
        bool is_string = false;
        bool decoded = decode_string(bytes, complete, event, used, &is_string);
        if (is_string) {
            return decoded;
        }
    }
    if (second == '[' || second == 'O') {
        // ESC [ parameters final, or ESC O final for keypad keys.
        for (size_t i = 2; i < bytes.len; i++) {
            unsigned char c = (unsigned char)bytes.data[i];
            if (c >= 0x40 && c <= 0x7e) {
                *used = i + 1;
                *event = csi_event(str_slice(bytes, 2, i), (char)c, str_slice(bytes, 0, *used));
                return true;
            }
        }
        if (!complete) {
            return false;
        }
        *used = bytes.len;
        *event = plain(KEY_UNKNOWN, bytes);
        return true;
    }
    // ESC followed by a key is that key with alt, and by a key's escape
    // sequence too, as some terminals send alt-up. Before anything else that
    // starts with ESC it is the escape key, such as when pressed twice.
    if (second == ESC && (bytes.len > 2 ? bytes.data[2] != '[' && bytes.data[2] != 'O' : complete)) {
        return lone_escape(bytes, event, used);
    }
    size_t rest_used;
    if (!input_decode(str_slice(bytes, 1, bytes.len), complete, event, &rest_used)) {
        return false;
    }
    if (second == ESC && event->key >= KEY_MOUSE) { // not a key
        return lone_escape(bytes, event, used);
    }
    *used = rest_used + 1;
    event->alt = true;
    event->raw = str_slice(bytes, 0, *used);
    return true;
}

bool input_string_continues(Event event)
{
    String raw = event.raw;
    return event.key == KEY_UNKNOWN && raw.len > 2 && raw.data[0] == ESC && starts_string(raw.data[1]) &&
           !str_ends_with(raw, S("\a")) && !str_ends_with(raw, S("\x1b\\"));
}

size_t input_string_rest(String bytes, bool *ended)
{
    *ended = false;
    for (size_t i = 0; i < bytes.len; i++) {
        if (bytes.data[i] == BEL) {
            *ended = true;
            return i + 1;
        }
        if (bytes.data[i] == ESC && i + 1 < bytes.len && bytes.data[i + 1] == '\\') {
            *ended = true;
            return i + 2;
        }
    }
    return bytes.len && bytes.data[bytes.len - 1] == ESC ? bytes.len - 1 : bytes.len;
}

String input_paste_text(String raw)
{
    return str_trim_suffix(str_trim_prefix(raw, PASTE_START), PASTE_END);
}

bool input_paste_continues(Event event)
{
    return event.key == KEY_PASTE && !str_ends_with(event.raw, PASTE_END);
}

size_t input_paste_rest(String bytes, String *text, bool *ended)
{
    size_t end;
    *ended = str_find(bytes, PASTE_END, &end);
    if (*ended) {
        *text = str_slice(bytes, 0, end);
        return end + PASTE_END.len;
    }
    size_t keep = min_size(PASTE_END.len - 1, bytes.len);
    while (keep > 0 && !str_starts_with(PASTE_END, str_slice(bytes, bytes.len - keep, bytes.len))) {
        keep--;
    }
    *text = str_slice(bytes, 0, bytes.len - keep);
    return text->len;
}

bool input_decode(String bytes, bool complete, Event *event, size_t *used)
{
    unsigned char first = (unsigned char)bytes.data[0];
    if (first == ESC) {
        return decode_escape(bytes, complete, event, used);
    }
    *used = 1;
    String raw = str_slice(bytes, 0, 1);
    switch (first) {
    case '\r':
    case '\n':
        *event = plain(KEY_ENTER, raw);
        return true;
    case '\t':
        *event = plain(KEY_TAB, raw);
        return true;
    case DEL:
    case 0x08:
        *event = plain(KEY_BACKSPACE, raw);
        return true;
    default:
        break;
    }
    if (first < 0x20) {
        *event = plain(KEY_CHAR, raw);
        event->codepoint = first == 0 ? ' ' : (uint32_t)('a' + first - 1);
        event->base = event->codepoint;
        event->ctrl = true;
        return true;
    }
    size_t length = first < 0x80 ? 1 : first >= 0xf0 ? 4 : first >= 0xe0 ? 3 : 2;
    if (bytes.len < length && !complete) {
        return false;
    }
    size_t position = 0;
    uint32_t codepoint;
    utf8_decode(bytes, &position, &codepoint);
    *used = position;
    *event = plain(KEY_CHAR, str_slice(bytes, 0, position));
    event->codepoint = codepoint;
    event->base = codepoint;
    return true;
}

static String unread(const InputReader *reader)
{
    return (String) { (const char *)reader->bytes + reader->at, reader->len - reader->at };
}

// fill moves the unread bytes to the front, then appends the bytes that
// arrive within wait_ms and all that follow at once; it reports whether any came.
static bool fill(InputReader *reader, Terminal *terminal, int wait_ms)
{
    memmove(reader->bytes, reader->bytes + reader->at, reader->len - reader->at);
    reader->len -= reader->at;
    reader->at = 0;
    size_t before = reader->len;
    unsigned char byte;
    while (reader->len < INPUT_READER_BYTES && terminal_read_byte(terminal, wait_ms, &byte)) {
        reader->bytes[reader->len++] = byte;
        wait_ms = 0;
    }
    return reader->len > before;
}

// read_part stores the next part of a paste or terminal string cut short.
static bool read_part(InputReader *reader, Terminal *terminal, Event *event)
{
    for (;;) {
        String bytes = unread(reader);
        String text;
        bool ended;
        size_t used = reader->pasting ? input_paste_rest(bytes, &text, &ended) : input_string_rest(bytes, &ended);
        if (used == 0) {
            if (fill(reader, terminal, 0)) {
                continue;
            }
            return false;
        }
        *event = plain(reader->pasting ? KEY_PASTE : KEY_UNKNOWN, str_slice(bytes, 0, used));
        reader->pasting = reader->pasting && !ended;
        reader->in_string = reader->in_string && !ended;
        reader->at += used;
        return true;
    }
}

bool input_read(InputReader *reader, Terminal *terminal, Event *event)
{
    if (reader->at == reader->len) {
        fill(reader, terminal, 0);
    }
    if (reader->at == reader->len) {
        return false;
    }
    if (reader->pasting || reader->in_string) {
        return read_part(reader, terminal, event);
    }
    size_t used;
    while (!input_decode(unread(reader), false, event, &used)) {
        // The start of an escape sequence: its rest is usually on its way.
        if (unread(reader).len == INPUT_READER_BYTES || !fill(reader, terminal, INPUT_ESCAPE_WAIT_MS)) {
            bool decoded = input_decode(unread(reader), true, event, &used);
            unused(decoded);
            break;
        }
    }
    reader->pasting = input_paste_continues(*event);
    reader->in_string = input_string_continues(*event);
    reader->at += used;
    return true;
}

void input_discard(InputReader *reader)
{
    memset(reader->bytes, 0, sizeof reader->bytes);
    reader->len = 0;
    reader->at = 0;
}
