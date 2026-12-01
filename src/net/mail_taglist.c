#include "mail_taglist.h"

static bool is_fws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

String mail_taglist_trim(String text)
{
    while (text.len > 0 && is_fws(text.data[0])) {
        text = str_slice(text, 1, text.len);
    }
    while (text.len > 0 && is_fws(text.data[text.len - 1])) {
        text.len--;
    }
    return text;
}

static bool is_tag_name(String name)
{
    if (name.len == 0) {
        return false;
    }
    for (size_t i = 0; i < name.len; i++) {
        char c = name.data[i];
        bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (!letter && (i == 0 || ((c < '0' || c > '9') && c != '_'))) {
            return false;
        }
    }
    return true;
}

bool mail_taglist_find(const MailTags *tags, const char *name, String *value)
{
    for (size_t i = 0; i < tags->count; i++) {
        if (str_equal(tags->items[i].name, S(name))) {
            *value = tags->items[i].value;
            return true;
        }
    }
    return false;
}

bool mail_taglist_parse(Arena *arena, String text, MailTags *tags)
{
    *tags = (MailTags){ 0 };
    StringList specs = str_split(arena, text, ';');
    for (size_t i = 0; i < specs.count; i++) {
        String spec = mail_taglist_trim(specs.items[i]);
        String name;
        String value;
        if (spec.len == 0 && i + 1 == specs.count) {
            break;
        }
        if (!str_cut(spec, '=', &name, &value)) {
            return false;
        }
        name = mail_taglist_trim(name);
        String existing;
        if (!is_tag_name(name) || mail_taglist_find(tags, str_cstr(arena, name), &existing)) {
            return false;
        }
        tags->items = arena_grow(arena, tags->items, &tags->capacity, tags->count, sizeof *tags->items);
        tags->items[tags->count++] = (MailTag){ .name = name, .value = mail_taglist_trim(value) };
    }
    return true;
}

bool mail_taglist_has_item(Arena *arena, String list, char separator, String item)
{
    StringList items = str_split(arena, list, separator);
    for (size_t i = 0; i < items.count; i++) {
        if (str_equal_ignore_case(mail_taglist_trim(items.items[i]), item)) { // modern-c: allow ascii-text
            return true;
        }
    }
    return false;
}
