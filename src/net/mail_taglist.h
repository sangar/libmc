#pragma once

#include "mc/core/arena.h"
#include "mc/text/str.h"

// MailTag is one tag=value of a tag-list, RFC 6376 3.2, the syntax of DKIM
// signatures and keys and of DMARC policy records, without the whitespace
// around its name and value.
typedef struct MailTag {
    String name;
    String value;
} MailTag;

typedef struct MailTags {
    MailTag *items; // in the order written
    size_t count;
    size_t capacity;
} MailTags;

// mail_taglist_parse reads text into tags; false for a malformed or repeated tag.
bool mail_taglist_parse(Arena *arena, String text, MailTags *tags);
bool mail_taglist_find(const MailTags *tags, const char *name, String *value);
// mail_taglist_has_item says whether list, items split at separator, holds item
// in any ASCII case, whitespace around the items aside.
bool mail_taglist_has_item(Arena *arena, String list, char separator, String item);
// mail_taglist_trim is text without the folding whitespace around it.
String mail_taglist_trim(String text);
