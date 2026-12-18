#include "test.h"

#include "mc/term/reply.h"

// read_part decodes bytes as all that has arrived and hands the event to reader.
static bool read_part(ReplyReader *reader, const char *bytes, Reply *reply)
{
    Event event;
    size_t used;
    return input_decode(S(bytes), true, &event, &used) && reply_read(reader, event, reply);
}

static void reply_reads_the_background(Test *test)
{
    ReplyReader reader = { 0 };
    Reply reply = { 0 };
    test_check(test, read_part(&reader, "\x1b]11;rgb:1e1e/8080/ffff\x1b\\", &reply) && reply.kind == REPLY_BACKGROUND &&
                         rgb_equal(reply.background, rgb_hex(0x1e80ff)),
               "four digits a channel, ended by ESC \\");
    test_check(test, read_part(&reader, "\x1b]11;rgba:f/F/0/ff\a", &reply) && rgb_equal(reply.background, rgb_hex(0xffff00)),
               "one digit a channel and an alpha, ended by BEL");
    test_check(test, !read_part(&reader, "\x1b]11;?\a", &reply) && !read_part(&reader, "\x1b]11;rgb:12/34\a", &reply) &&
                         !read_part(&reader, "\x1b]11;rgb:12345/0/0\a", &reply) && !read_part(&reader, "\x1b]10;rgb:0/0/0\a", &reply),
               "nothing else is a background");
}

static void reply_reads_synchronized_output(Test *test)
{
    ReplyReader reader = { 0 };
    Reply reply = { 0 };
    test_check(test, read_part(&reader, "\x1b[?2026;2$y", &reply) && reply.kind == REPLY_SYNC && reply.sync, "the mode is known");
    test_check(test, read_part(&reader, "\x1b[?2026;0$y", &reply) && reply.kind == REPLY_SYNC && !reply.sync, "the mode is not");
    test_check(test, !read_part(&reader, "\x1b[?2004;1$y", &reply), "another mode's report is no reply");
}

static void reply_reads_graphics(Test *test)
{
    ReplyReader reader = { 0 };
    Reply reply = { 0 };
    test_check(test, read_part(&reader, "\x1b_Gi=31;OK\x1b\\", &reply) && reply.kind == REPLY_GRAPHICS && reply.graphics,
               "the terminal shows pictures");
    test_check(test, read_part(&reader, "\x1b_Gi=31;EINVAL:unknown format\x1b\\", &reply) && reply.kind == REPLY_GRAPHICS &&
                         !reply.graphics,
               "an error says it does not show these");
    test_check(test, !read_part(&reader, "\x1b_Gi=7;OK\x1b\\", &reply), "an answer about another picture is no reply");
}

static void reply_joins_its_parts(Test *test)
{
    ReplyReader reader = { 0 };
    Reply reply = { 0 };
    test_check(test, !read_part(&reader, "\x1b]11;rgb:1111/", &reply), "the first part");
    test_check(test, !reply_read(&reader, (Event) { .key = KEY_UNKNOWN, .raw = S("2222/") }, &reply), "the next");
    test_check(test, reply_read(&reader, (Event) { .key = KEY_UNKNOWN, .raw = S("3333\a") }, &reply) &&
                         rgb_equal(reply.background, rgb_hex(0x112233)),
               "the last completes it");
    String long_string = str_concat(test->arena, S("\x1b]11;"), str_repeat(test->arena, S("0"), 500));
    test_check(test, !read_part(&reader, long_string.data, &reply) &&
                         !reply_read(&reader, (Event) { .key = KEY_UNKNOWN, .raw = S("rgb:0/0/0\a") }, &reply),
               "a string too long for a reply is skipped");
    test_check(test, read_part(&reader, "\x1b]11;rgb:0/0/0\a", &reply), "and the next reply is read");
    test_check(test, !read_part(&reader, "\x1b_Gi=3", &reply) &&
                         reply_read(&reader, (Event) { .key = KEY_UNKNOWN, .raw = S("1;OK\x1b\\") }, &reply) &&
                         reply.graphics,
               "a picture answer comes in parts too");
}

const TestCase TERM_REPLY_TESTS[] = {
    { "reply_reads_the_background", reply_reads_the_background },
    { "reply_reads_synchronized_output", reply_reads_synchronized_output },
    { "reply_reads_graphics", reply_reads_graphics },
    { "reply_joins_its_parts", reply_joins_its_parts },
    { nullptr, nullptr },
};
