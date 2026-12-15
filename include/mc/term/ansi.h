#pragma once

#include "mc/text/str.h"

// Text written for a terminal: UTF-8 with escape sequences in it, CSI such as
// colours and OSC such as hyperlinks, which take no columns.

// ansi_width is the number of columns text takes on a terminal.
size_t ansi_width(String text);
// ansi_truncate is the longest prefix of text that takes at most columns
// columns. It keeps the escape sequences before the cut and the combining
// marks of the last character it keeps.
String ansi_truncate(String text, size_t columns);
// ansi_strip is text without its escape sequences, in arena.
String ansi_strip(Arena *arena, String text);
// Escape sequences that turn a terminal mode on and off, for a program that
// takes the whole terminal. It turns off what it turned on, in the reverse
// order, before it exits or suspends.
//
// The alternate screen leaves the main screen as it was until it is left.
// With autowrap off, writing in the last column does not move to the next
// line. The mouse sequences report presses, releases and the wheel in the SGR
// form input_decode reads. Bracketed paste makes a paste one KEY_PASTE.
// Between ANSI_SYNC_BEGIN and ANSI_SYNC_END the terminal holds what it is
// sent and shows it at once.
#define ANSI_ALT_SCREEN_ON "\x1b[?1049h"
#define ANSI_ALT_SCREEN_OFF "\x1b[?1049l"
#define ANSI_CURSOR_HIDE "\x1b[?25l"
#define ANSI_CURSOR_SHOW "\x1b[?25h"
#define ANSI_AUTOWRAP_OFF "\x1b[?7l"
#define ANSI_AUTOWRAP_ON "\x1b[?7h"
#define ANSI_MOUSE_ON "\x1b[?1000h\x1b[?1006h"
#define ANSI_MOUSE_OFF "\x1b[?1006l\x1b[?1000l"
#define ANSI_PASTE_ON "\x1b[?2004h"
#define ANSI_PASTE_OFF "\x1b[?2004l"
#define ANSI_SYNC_BEGIN "\x1b[?2026h"
#define ANSI_SYNC_END "\x1b[?2026l"
#define ANSI_RESET_STYLE "\x1b[0m"

// ansi_escape_end is the offset just past the escape sequence at start, where
// text holds ESC: a CSI ends at its final byte, an OSC at BEL or ESC \, any
// other after the byte that follows ESC.
size_t ansi_escape_end(String text, size_t start);
