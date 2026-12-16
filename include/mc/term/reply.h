#pragma once

#include "mc/term/color.h"
#include "mc/term/input.h"

// What a program asks the terminal and how it reads the answers, which come
// as input. A terminal that does not know a question says nothing, so ask and
// go on: never wait for an answer.

// REPLY_ASK_BACKGROUND asks for the background colour. REPLY_ASK_SYNC asks
// whether the terminal holds what it is sent from ANSI_SYNC_BEGIN until
// ANSI_SYNC_END.
#define REPLY_ASK_BACKGROUND "\x1b]11;?\x1b\\"
#define REPLY_ASK_SYNC "\x1b[?2026$p"

typedef enum ReplyKind { REPLY_BACKGROUND, REPLY_SYNC } ReplyKind;

typedef struct Reply {
    ReplyKind kind;
    Rgb background; // for REPLY_BACKGROUND
    bool sync;      // for REPLY_SYNC, whether the terminal does it
} Reply;

enum { REPLY_READER_BYTES = 128 };

// ReplyReader puts a reply together from the parts input_read makes of one
// that arrives slowly. ReplyReader reader = { 0 }; has read nothing.
typedef struct ReplyReader {
    char bytes[REPLY_READER_BYTES];
    size_t len;
    bool continues;
} ReplyReader;

// reply_read takes each KEY_UNKNOWN event in turn and returns whether it
// completed a reply to one of the questions above, stored in *reply. Other
// events are no part of a reply: keep them out.
bool reply_read(ReplyReader *reader, Event event, Reply *reply);
