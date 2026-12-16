#include "test.h"

#include "mc/platform/platform.h"
#include "mc/text/path.h"
#include "mc/platform/pty.h"
#include "mc/platform/terminal.h"
#include "mc/term/input.h"

#include <signal.h>
#include <stdlib.h>

enum { OUTPUT_DEADLINE_MS = 5000 };

static const PtySize SIZE = { .columns = 100, .rows = 30, .width_pixels = 900, .height_pixels = 600 };

static StringList shell(Arena *arena, const char *script)
{
    const char *const argv[] = { "sh", "-c", script };
    return strlist_of(arena, countof(argv), argv);
}

// read_until_hangup collects what the child writes until its terminal closes.
static String read_until_hangup(Arena *arena, Pty *pty)
{
    StringBuilder output = str_builder_create(arena, 256);
    int64_t deadline = clock_monotonic_ns() + (int64_t)OUTPUT_DEADLINE_MS * NS_PER_MILLISECOND;
    char buffer[512];
    while (clock_monotonic_ns() < deadline) {
        size_t got;
        PtyEvent event = pty_read(pty, 50, buffer, sizeof buffer, &got);
        if (event == PTY_HANGUP) {
            break;
        }
        str_builder_append(&output, (String) { buffer, got });
    }
    return str_builder_finish(&output);
}

static bool wait_for_exit(Pty *pty, int *exit_code, int *signal)
{
    int64_t deadline = clock_monotonic_ns() + (int64_t)OUTPUT_DEADLINE_MS * NS_PER_MILLISECOND;
    while (clock_monotonic_ns() < deadline) {
        if (pty_reap(pty, exit_code, signal)) {
            return true;
        }
        clock_sleep_ms(10);
    }
    return false;
}

static void pty_runs_a_program_on_a_terminal(Test *test)
{
    Arena *a = test->arena;
    Err err = { 0 };
    const char *const env[] = { "MC_PTY_GREETING=hello", "HOME=/nowhere" };
    String dir;
    test_check(test, dir_create_temp(a, S("mc-pty-"), &dir, &err) == ERR_OK, "create a temp dir");
    String resolved;
    test_check(test, path_resolve(a, dir, &resolved, &err) == ERR_OK, "resolve the temp dir");
    Pty pty;
    Error spawned = pty_spawn(a, shell(a, "test -t 1 && echo \"$MC_PTY_GREETING $HOME\"; pwd; stty size; exit 3"),
                              dir, strlist_of(a, countof(env), env), SIZE, &pty, &err);
    test_check(test, spawned == ERR_OK, "spawn sh");
    String output = read_until_hangup(a, &pty);
    test_check(test, str_contains(output, S("hello /nowhere\r\n")), "env entries add to and replace the environment");
    test_check(test, str_contains(output, str_format(a, "%.*s\r\n", (int)resolved.len, resolved.data)),
               "runs in cwd");
    test_check(test, str_contains(output, S("30 100\r\n")), "the terminal has the given size");
    int exit_code;
    int signal;
    test_check(test, wait_for_exit(&pty, &exit_code, &signal) && exit_code == 3 && signal == 0, "reaps the exit code");
    test_check(test, pty.pid == 0 && !pty_reap(&pty, &exit_code, &signal), "reaps only once");
    pty_close(&pty);
    test_check(test, dir_remove_all(dir, &err) == ERR_OK, "remove the temp dir");
}

static void pty_passes_input_and_signals_the_group(Test *test)
{
    Arena *a = test->arena;
    Err err = { 0 };
    Pty pty;
    test_check(test, pty_spawn(a, shell(a, "read line; echo \"got $line\"; sleep 30 & wait"), S(""), (StringList) { 0 },
                               SIZE, &pty, &err) == ERR_OK,
               "spawn sh");
    test_check(test, pty_write(&pty, S("ping\r"), 1000, &err) == ERR_OK, "type a line");
    String echoed = { 0 };
    int64_t deadline = clock_monotonic_ns() + (int64_t)OUTPUT_DEADLINE_MS * NS_PER_MILLISECOND;
    StringBuilder output = str_builder_create(a, 256);
    while (!str_contains(echoed, S("got ping")) && clock_monotonic_ns() < deadline) {
        char buffer[256];
        size_t got;
        if (pty_read(&pty, 50, buffer, sizeof buffer, &got) == PTY_DATA) {
            str_builder_append(&output, (String) { buffer, got });
            echoed = str_builder_finish(&output);
        }
    }
    test_check(test, str_contains(echoed, S("got ping")), "the program reads what was typed");
    test_check(test, pty_resize(&pty, (PtySize) { .columns = 120, .rows = 40 }, &err) == ERR_OK, "resize");
    test_check(test, pty_signal(&pty, PTY_TERMINATE, &err) == ERR_OK, "signal the group");
    int exit_code;
    int signal;
    test_check(test, wait_for_exit(&pty, &exit_code, &signal) && signal == SIGTERM, "the signal ends the child");
    test_check(test, read_until_hangup(a, &pty).len < 4096, "the terminal hangs up once the group is gone");
    pty_close(&pty);
}

static void pty_env_removes_and_finds_programs_on_the_childs_path(Test *test)
{
    Arena *a = test->arena;
    Err err = { 0 };
    String dir;
    test_check(test, dir_create_temp(a, S("mc-pty-path-"), &dir, &err) == ERR_OK, "create a temp dir");
    String tool = path_join(a, dir, S("mc-pty-tool"));
    test_check(test, file_write_all(tool, S("#!/bin/sh\necho \"tool ${HOME-unset}\"\n"), 0755, &err) == ERR_OK,
               "write a program");
    const char *const env[] = { "HOME", "PATH" };
    StringList overrides = strlist_of(a, countof(env), env);
    overrides.items[1] = str_format(a, "PATH=%.*s:/bin:/usr/bin", (int)dir.len, dir.data);
    const char *const argv[] = { "mc-pty-tool" };
    Pty pty;
    Error spawned = pty_spawn(a, strlist_of(a, 1, argv), S(""), overrides, SIZE, &pty, &err);
    test_check(test, spawned == ERR_OK, "a program on the child's PATH");
    if (spawned == ERR_OK) {
        test_check(test, str_contains(read_until_hangup(a, &pty), S("tool unset")), "a bare NAME removes it");
        int exit_code;
        int signal;
        wait_for_exit(&pty, &exit_code, &signal);
        pty_close(&pty);
    }
    test_check(test, dir_remove_all(dir, &err) == ERR_OK, "remove the temp dir");
}

static void pty_reports_what_cannot_start(Test *test)
{
    Arena *a = test->arena;
    Err err = { 0 };
    const char *const missing[] = { "mc-no-such-program" };
    Pty pty;
    Error spawned = pty_spawn(a, strlist_of(a, 1, missing), S(""), (StringList) { 0 }, SIZE, &pty, &err);
    test_check(test, spawned == ERR_NOT_FOUND, "a program not on PATH");
    const char *const missing_path[] = { "/mc/no/such/program" };
    spawned = pty_spawn(a, strlist_of(a, 1, missing_path), S(""), (StringList) { 0 }, SIZE, &pty, &err);
    test_check(test, spawned == ERR_NOT_FOUND, "a path to nothing");
    const char *const relative[] = { "./sh" };
    spawned = pty_spawn(a, strlist_of(a, 1, relative), S("/bin"), (StringList) { 0 }, SIZE, &pty, &err);
    test_check(test, spawned == ERR_OK, "a relative path starts in cwd");
    int exit_code;
    int signal;
    test_check(test, pty_signal(&pty, PTY_KILL, &err) == ERR_OK && wait_for_exit(&pty, &exit_code, &signal),
               "it ran");
    pty_close(&pty);
    test_check(test, pty_spawn(a, shell(a, "true"), S("/mc/no/such/dir"), (StringList) { 0 }, SIZE, &pty, &err) ==
                         ERR_NOT_FOUND,
               "a missing working directory");
}

// terminal_round_trip opens and closes the controlling terminal, then
// aborts to show it got that far.
void terminal_round_trip(void)
{
    Terminal *terminal;
    if (terminal_open(&terminal, nullptr) != ERR_OK) {
        return;
    }
    terminal_close(terminal);
    abort();
}

// terminal_size_round_trip aborts only if the controlling terminal is SIZE, pixels included.
void terminal_size_round_trip(void)
{
    Terminal *terminal;
    if (terminal_open(&terminal, nullptr) != ERR_OK) {
        return;
    }
    TerminalSize size = terminal_size(terminal);
    terminal_close(terminal);
    if (size.columns == SIZE.columns && size.rows == SIZE.rows && size.width_pixels == SIZE.width_pixels &&
        size.height_pixels == SIZE.height_pixels) {
        abort();
    }
}

// terminal_reads_lines runs stty on the controlling terminal and reports
// whether it reads lines, as a shell's terminal does.
static bool terminal_reads_lines(Arena *arena)
{
    const char *const args[] = { "/bin/sh", "-c", "stty -a | grep -q -- '-icanon'" };
    int raw = 1;
    Error ran = process_run_interactive(arena, strlist_of(arena, countof(args), args), &raw, nullptr);
    return ran == ERR_OK && raw != 0;
}

// terminal_lend_round_trip aborts only if a program it lends the controlling
// terminal to reads lines from it, and one run before and after does not.
void terminal_lend_round_trip(void)
{
    Terminal *terminal;
    if (terminal_open(&terminal, nullptr) != ERR_OK) {
        return;
    }
    Arena *arena = arena_create(0);
    bool before = terminal_reads_lines(arena);
    terminal_lend(terminal);
    bool lent = terminal_reads_lines(arena);
    terminal_reclaim(terminal);
    bool after = terminal_reads_lines(arena);
    bool redraws = terminal_wait(terminal, OUTPUT_DEADLINE_MS).resized;
    terminal_close(terminal);
    arena_destroy(arena);
    if (!before && lent && !after && redraws) {
        abort();
    }
}

static bool reader_is_clear(const InputReader *reader)
{
    bool clear = true;
    for (size_t i = 0; i < sizeof reader->bytes; i++) {
        clear = clear && reader->bytes[i] == 0;
    }
    return clear;
}

// input_read_transcript writes ready, then a line for each event it reads
// from the controlling terminal, a paste once it has all of it, until q. It
// discards what came with a !.
void input_read_transcript(void)
{
    Terminal *terminal;
    if (terminal_open(&terminal, nullptr) != ERR_OK) {
        return;
    }
    Arena *arena = arena_create(0);
    InputReader *reader = arena_push(arena, sizeof *reader);
    Error written = terminal_write(terminal, S("ready\r\n"), nullptr);
    size_t paste_bytes = 0;
    size_t paste_parts = 0;
    bool quit = false;
    while (written == ERR_OK && !quit && terminal_wait(terminal, OUTPUT_DEADLINE_MS).input) {
        Event event;
        while (written == ERR_OK && !quit && input_read(reader, terminal, &event)) {
            String line = S("other");
            if (event.key == KEY_CHAR) {
                quit = event.codepoint == 'q';
                line = str_format(arena, "char %c", (char)event.codepoint);
                if (event.codepoint == '!') {
                    input_discard(reader);
                    written = terminal_write(terminal, reader_is_clear(reader) ? S("cleared\r\n") : S("kept\r\n"), nullptr);
                    continue;
                }
            } else if (event.key == KEY_UP || event.key == KEY_DOWN || event.key == KEY_ESCAPE) {
                line = event.key == KEY_UP ? S("up") : event.key == KEY_DOWN ? S("down") : S("escape");
            } else if (event.key == KEY_PASTE) {
                paste_bytes += input_paste_text(event.raw).len;
                paste_parts++;
                if (input_paste_continues(event)) {
                    continue;
                }
                line = str_format(arena, "paste %zu bytes in %s", paste_bytes, paste_parts > 1 ? "parts" : "one");
            }
            written = terminal_write(terminal, str_concat(arena, line, S("\r\n")), nullptr);
        }
    }
    terminal_close(terminal);
    arena_destroy(arena);
}

// read_until holds what the child has written into output until it contains want.
static bool read_until(Pty *pty, StringBuilder *output, String want)
{
    int64_t deadline = clock_monotonic_ns() + (int64_t)OUTPUT_DEADLINE_MS * NS_PER_MILLISECOND;
    while (!str_contains(str_builder_finish(output), want) && clock_monotonic_ns() < deadline) {
        char buffer[512];
        size_t got;
        if (pty_read(pty, 50, buffer, sizeof buffer, &got) == PTY_DATA) {
            str_builder_append(output, (String) { buffer, got });
        }
    }
    return str_contains(str_builder_finish(output), want);
}

static void input_read_waits_for_escapes_and_splits_long_pastes(Test *test)
{
    Arena *a = test->arena;
    Err err = { 0 };
    const char *const args[] = { "", "--abort-case", "input_read_transcript" };
    StringList argv = strlist_of(a, countof(args), args);
    test_check(test, process_executable_path(a, &argv.items[0], &err) == ERR_OK, "find the test binary");
    Pty pty;
    test_check(test, pty_spawn(a, argv, S(""), (StringList) { 0 }, SIZE, &pty, &err) == ERR_OK, "spawn it");
    StringBuilder output = str_builder_create(a, 256);
    test_check(test, read_until(&pty, &output, S("ready\r\n")), "the reader starts");

    test_check(test, pty_write(&pty, S("a\x1b[A"), 1000, &err) == ERR_OK, "type a and up at once");
    test_check(test, read_until(&pty, &output, S("char a\r\nup\r\n")), "a key, then a whole sequence");
    test_check(test, pty_write(&pty, S("\x1b["), 1000, &err) == ERR_OK, "type the start of down");
    clock_sleep_ms(5);
    test_check(test, pty_write(&pty, S("B"), 1000, &err) == ERR_OK, "type the rest of down");
    test_check(test, read_until(&pty, &output, S("down\r\n")), "the rest arriving within the wait");
    test_check(test, pty_write(&pty, S("\x1b"), 1000, &err) == ERR_OK, "press escape");
    test_check(test, read_until(&pty, &output, S("escape\r\n")), "a lone escape after the wait");

    test_check(test, pty_write(&pty, S("\x1b\x1b"), 1000, &err) == ERR_OK, "press escape twice");
    test_check(test, read_until(&pty, &output, S("escape\r\nescape\r\nescape\r\n")), "both, not alt-escape");
    test_check(test, pty_write(&pty, S("s!secret\r"), 1000, &err) == ERR_OK, "type behind a !");
    test_check(test, read_until(&pty, &output, S("char s\r\ncleared\r\n")), "discarding clears the buffer");
    test_check(test, pty_write(&pty, S("b"), 1000, &err) == ERR_OK, "type on");
    test_check(test, read_until(&pty, &output, S("cleared\r\nchar b\r\n")), "and what was typed behind it never comes");

    String text = str_repeat(a, S("x"), INPUT_READER_BYTES + 1000);
    String paste = str_concat(a, str_concat(a, S("\x1b[200~"), text), S("\x1b[201~"));
    test_check(test, pty_write(&pty, paste, 5000, &err) == ERR_OK, "paste more than the reader holds");
    String whole = str_format(a, "paste %zu bytes in parts\r\n", text.len);
    test_check(test, read_until(&pty, &output, whole), "every byte of the paste, in parts");
    test_check(test, pty_write(&pty, S("q"), 1000, &err) == ERR_OK, "quit");
    test_check(test, read_until(&pty, &output, S("char q\r\n")), "keys after the paste");

    int exit_code;
    int signal;
    if (!wait_for_exit(&pty, &exit_code, &signal)) {
        Error killed = pty_signal(&pty, PTY_KILL, nullptr);
        unused(killed);
        wait_for_exit(&pty, &exit_code, &signal);
    }
    pty_close(&pty);
}

// aborts_on_a_pseudo_terminal runs the test binary's abort_case on a terminal of SIZE.
static bool aborts_on_a_pseudo_terminal(Test *test, const char *abort_case)
{
    Arena *a = test->arena;
    Err err = { 0 };
    const char *const args[] = { "", "--abort-case", abort_case };
    StringList argv = strlist_of(a, countof(args), args);
    test_check(test, process_executable_path(a, &argv.items[0], &err) == ERR_OK, "find the test binary");
    Pty pty;
    test_check(test, pty_spawn(a, argv, S(""), (StringList) { 0 }, SIZE, &pty, &err) == ERR_OK, "spawn it");
    read_until_hangup(a, &pty);
    int exit_code;
    int signal;
    bool ended = wait_for_exit(&pty, &exit_code, &signal);
    if (!ended) {
        Error killed = pty_signal(&pty, PTY_KILL, nullptr);
        unused(killed);
        wait_for_exit(&pty, &exit_code, &signal);
    }
    pty_close(&pty);
    return ended && signal == SIGABRT;
}

static void terminal_closes_on_a_pseudo_terminal(Test *test)
{
    test_check(test, aborts_on_a_pseudo_terminal(test, "terminal_round_trip"), "terminal_close returns");
}

static void terminal_is_lent_to_a_program(Test *test)
{
    test_check(test, aborts_on_a_pseudo_terminal(test, "terminal_lend_round_trip"),
               "line mode while it is lent, raw mode and a redraw after");
}

static void terminal_reports_its_size_in_pixels(Test *test)
{
    test_check(test, aborts_on_a_pseudo_terminal(test, "terminal_size_round_trip"), "columns, rows and pixels");
}

// caught runs a shell that says which of HUP and QUIT it gets, sends it
// signal, and returns what it said.
static String caught(Test *test, PtySignal signal)
{
    Arena *a = test->arena;
    Pty pty;
    const char *script = "trap 'echo got HUP; exit 0' HUP; trap 'echo got QUIT; exit 0' QUIT; echo ready; "
                         "while :; do sleep 0.05; done";
    if (pty_spawn(a, shell(a, script), S(""), (StringList) { 0 }, SIZE, &pty, nullptr) != ERR_OK) {
        return S("");
    }
    StringBuilder output = str_builder_create(a, 256);
    String said = S("");
    bool sent = false;
    int64_t deadline = clock_monotonic_ns() + (int64_t)OUTPUT_DEADLINE_MS * NS_PER_MILLISECOND;
    while (!str_contains(said, S("got ")) && clock_monotonic_ns() < deadline) {
        char buffer[256];
        size_t got;
        if (pty_read(&pty, 50, buffer, sizeof buffer, &got) == PTY_DATA) {
            str_builder_append(&output, (String) { buffer, got });
            said = str_builder_finish(&output);
        }
        if (!sent && str_contains(said, S("ready"))) {
            sent = pty_signal(&pty, signal, nullptr) == ERR_OK;
        }
    }
    int exit_code;
    int ended;
    if (!wait_for_exit(&pty, &exit_code, &ended)) {
        Error killed = pty_signal(&pty, PTY_KILL, nullptr);
        unused(killed);
        wait_for_exit(&pty, &exit_code, &ended);
    }
    pty_close(&pty);
    return said;
}

static void pty_sends_reload_and_quit(Test *test)
{
    test_check(test, str_contains(caught(test, PTY_RELOAD), S("got HUP")), "SIGHUP");
    test_check(test, str_contains(caught(test, PTY_QUIT), S("got QUIT")), "SIGQUIT");
}

const TestCase PTY_TESTS[] = {
    { "pty_runs_a_program_on_a_terminal", pty_runs_a_program_on_a_terminal },
    { "pty_passes_input_and_signals_the_group", pty_passes_input_and_signals_the_group },
    { "pty_env_removes_and_finds_programs_on_the_childs_path", pty_env_removes_and_finds_programs_on_the_childs_path },
    { "pty_reports_what_cannot_start", pty_reports_what_cannot_start },
    { "terminal_closes_on_a_pseudo_terminal", terminal_closes_on_a_pseudo_terminal },
    { "terminal_reports_its_size_in_pixels", terminal_reports_its_size_in_pixels },
    { "terminal_is_lent_to_a_program", terminal_is_lent_to_a_program },
    { "input_read_waits_for_escapes_and_splits_long_pastes", input_read_waits_for_escapes_and_splits_long_pastes },
    { "pty_sends_reload_and_quit", pty_sends_reload_and_quit },
    { nullptr, nullptr },
};
