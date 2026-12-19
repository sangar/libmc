#pragma once

#include "mc/platform/terminal.h"
#include "mc/text/str.h"

typedef enum Key {
    KEY_CHAR,
    KEY_ENTER,
    KEY_TAB,
    KEY_BACKTAB,
    KEY_BACKSPACE,
    KEY_ESCAPE,
    KEY_UP,
    KEY_DOWN,
    KEY_LEFT,
    KEY_RIGHT,
    KEY_HOME,
    KEY_END,
    KEY_PAGE_UP,
    KEY_PAGE_DOWN,
    KEY_INSERT,
    KEY_DELETE,
    KEY_SHIFT, // A modifier key on its own, which only the kitty protocol reports.
    KEY_CTRL,
    KEY_ALT,
    KEY_MOUSE,
    KEY_PASTE,
    KEY_FOCUS_IN,
    KEY_FOCUS_OUT,
    KEY_UNKNOWN,
} Key;

typedef enum MouseAction {
    MOUSE_PRESS,
    MOUSE_RELEASE,
    MOUSE_DRAG,
    MOUSE_WHEEL_UP,
    MOUSE_WHEEL_DOWN,
} MouseAction;

// KeyPhase is whether a key went down, repeats while held or came up. Only
// the kitty keyboard protocol reports repeats and releases; without it every
// key is a press.
typedef enum KeyPhase { KEY_PRESS, KEY_REPEAT, KEY_RELEASE } KeyPhase;

// INPUT_KITTY_KEYS_ON asks a terminal that speaks the kitty keyboard protocol
// to report every key, modifiers included, as an escape code with its phase,
// until INPUT_KITTY_KEYS_OFF. Other terminals ignore both.
#define INPUT_KITTY_KEYS_ON "\x1b[>31u"
#define INPUT_KITTY_KEYS_OFF "\x1b[<u"

// Event is one key press, mouse action or paste. raw is the bytes it came
// from, a view into the decoded input, for passing it on to a program.
typedef struct Event {
    Key key;
    uint32_t codepoint; // for KEY_CHAR, lower case for a control key
    uint32_t base;      // for KEY_CHAR, the key itself, without shift or caps lock, the same from press to release
    bool ctrl;
    bool alt;
    KeyPhase phase;
    MouseAction mouse;
    int mouse_button; // 0 left, 1 middle, 2 right
    int x;            // 0-based column of a mouse event
    int y;
    String raw;
} Event;

// input_decode decodes the event at the start of bytes and stores how many
// bytes it took. It returns false when bytes hold only the start of an event
// and more may follow; with complete set, nothing more will come, so a lone
// escape is the escape key. Escape pressed twice is two escapes, but an
// escape before an arrow's or another key's sequence is alt with that key.
// bytes must not be empty.
bool input_decode(String bytes, bool complete, Event *event, size_t *used);

// A paste longer than what is read at once arrives in parts: input_decode
// makes the first part a KEY_PASTE without its end, and the bytes that follow
// are more of it until its end marker.

// A terminal string, such as a reply to an OSC query, is one KEY_UNKNOWN
// event. Those are OSC, DCS, SOS, PM and APC, ended by BEL or ESC \. One
// longer than what is read at once arrives in parts like a paste, so its
// bytes are never taken for keys. Only one that opens as a reply does, with
// a digit or, for kitty's graphics answer, ESC _ G, is waited for or
// continued; ESC P followed by a letter stays alt-P and that letter.

// input_string_continues reports whether a terminal string was cut short.
bool input_string_continues(Event event);
// input_string_rest takes what continues a terminal string: the bytes up to
// and including its end, or all of bytes but an escape that could start the
// end. It stores whether the string ended and returns the bytes taken.
size_t input_string_rest(String bytes, bool *ended);

// input_paste_text is the text of a KEY_PASTE without its markers.
String input_paste_text(String raw);
// input_paste_continues reports whether a KEY_PASTE was cut short.
bool input_paste_continues(Event event);
// input_paste_rest takes what continues a paste: the text up to the end
// marker, or all of bytes but a tail that could start the end marker. It
// stores that text and whether the paste ended, and returns the bytes taken.
size_t input_paste_rest(String bytes, String *text, bool *ended);

enum { INPUT_READER_BYTES = 8192, INPUT_ESCAPE_WAIT_MS = 30 };

// InputReader turns what a terminal sends into events. It keeps the start of
// an event until its rest arrives, and takes an escape sequence whose rest
// does not come within INPUT_ESCAPE_WAIT_MS as keys, a lone escape as the
// escape key. A paste or terminal string longer than INPUT_READER_BYTES comes
// in parts: each part of a paste is a KEY_PASTE whose input_paste_text is the
// part's text and for which input_paste_continues holds until the last one;
// each part of a terminal string is a KEY_UNKNOWN.
// InputReader reader = { 0 }; has read nothing.
typedef struct InputReader {
    unsigned char bytes[INPUT_READER_BYTES];
    size_t len;
    size_t at; // where the next event starts
    bool pasting;
    bool in_string;
} InputReader;

// input_read stores the next event from terminal and returns true, or returns
// false when none has arrived. It waits only for the rest of an escape
// sequence. event->raw stays valid until the next call.
bool input_read(InputReader *reader, Terminal *terminal, Event *event);
// input_discard forgets what has been read but not yet handed on, and clears
// every byte it holds, event->raw too. Call it after reading a secret, so
// that no copy stays here and what was typed or pasted behind it is not taken
// for more input. The rest of a paste under way still comes as one.
void input_discard(InputReader *reader);
