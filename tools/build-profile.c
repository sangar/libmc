// build-profile prints where the time of a build goes, from a report: how long each step of each build
// took and, from the -ftime-trace clang wrote for each unit, the compile time of the project's own code
// and of its dependencies, the slowest units, and the headers that cost the own code the most to parse.
//
// libmc's ./nob profile writes a report for libmc. build-profile record writes one for any project whose
// build compiles with $CC: it runs the build with $CC set to build-profile, which then runs as the
// compiler, adds -ftime-trace to each compile, runs the real compiler and logs what it ran.

#include <stdio.h>
#include <string.h>

#include "mc/container/sort.h"
#include "mc/container/strmap.h"
#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/encoding/json.h"
#include "mc/encoding/node.h"
#include "mc/platform/platform.h"
#include "mc/text/path.h"
#include "mc/text/str.h"
#include "mc/text/table.h"

static const char USAGE[] = "usage: build-profile REPORT\n"
                            "       build-profile record [--] COMMAND [ARGUMENT...]\n";
static const char HELP[] =
    "Print where the time of a build goes, from clang's -ftime-trace of each unit.\n"
    "\n"
    "usage: build-profile REPORT\n"
    "       build-profile record [--] COMMAND [ARGUMENT...]\n"
    "\n"
    "REPORT is what libmc's ./nob profile or build-profile record wrote.\n"
    "\n"
    "record runs COMMAND, a build that compiles with $CC, with $CC set to\n"
    "build-profile. Each compile then gets -ftime-trace and runs with the real\n"
    "compiler, $CC or cc, which must be clang. It writes\n"
    "out/build-profile/report.json and prints it. A build that fingerprints its\n"
    "compile commands, as libmc's does, compiles everything again the next time\n"
    "it runs without record.\n"
    "\n"
    "examples:\n"
    "  out/profile/build-profile out/profile/report.json\n"
    "  ./nob clean && deps/libmc/out/release/build-profile record -- ./nob\n";

enum { TOP_COUNT = 10, REPORT_VERSION = 1 };

// A recording runs the build with $CC set to this program, which then runs as the compiler, with the real
// one in ENV_COMPILER and the directory the recording runs in in ENV_ROOT.
static const char ENV_COMPILER[] = "BUILD_PROFILE_CC";
static const char ENV_ROOT[] = "BUILD_PROFILE_ROOT";
// RECORD_DIR, below the root, holds the recording: the log of every compile and link, the traces and the report.
static const char RECORD_DIR[] = "out/build-profile";

// Times are in microseconds, as clang's traces record them.

// Unit is the compile of one translation unit.
typedef struct {
    String source;
    int64_t total;
    int64_t frontend;
    int64_t backend;
} Unit;

// Header is the parsing of one header in the own code, including the headers it includes, summed over
// the units that parse it. clang leaves out a parse that takes less than half a millisecond.
typedef struct {
    String path;
    int64_t total;
    size_t parses;
} Header;

static bool is_dependency(String source)
{
    return str_starts_with(source, S("deps/"));
}

static String seconds(Arena *arena, double value)
{
    return str_format(arena, "%.2fs", value);
}

static String trace_seconds(Arena *arena, int64_t microseconds)
{
    return seconds(arena, (double)microseconds / 1e6);
}

[[nodiscard]] static Error read_json(Arena *arena, String path, Node **root, Err *err)
{
    String text;
    Error result = file_read_all(arena, path, &text, err);
    if (result != ERR_OK) {
        return result;
    }
    result = json_parse(arena, text, root, err);
    if (result != ERR_OK) {
        return err_wrap(err, result, "%.*s", (int)path.len, path.data);
    }
    return ERR_OK;
}

static void add_header(Arena *arena, StrMap *headers, String path, int64_t duration)
{
    Header *header = strmap_get(headers, path);
    if (header == nullptr) {
        header = arena_push(arena, sizeof *header);
        *header = (Header){ .path = str_copy(arena, path) };
        strmap_put(headers, header->path, header);
    }
    header->total += duration;
    header->parses++;
}

// read_trace fills in unit's times from its trace and, for a unit of the own code, adds the time each
// header took to headers. Recent clang records a header as a begin and an end event, the end right
// after its begin; older clang as one complete event with a duration.
[[nodiscard]] static Error read_trace(Arena *arena, Arena *scratch, String path, Unit *unit, StrMap *headers,
                                      Err *err)
{
    ArenaMark mark = arena_mark(scratch);
    Node *root = nullptr;
    Error result = read_json(scratch, path, &root, err);
    const Node *events = node_get(root, S("traceEvents"));
    if (result == ERR_OK && (events == nullptr || events->kind != NODE_SEQUENCE)) {
        result = err_set(err, ERR_PARSE, "%.*s has no traceEvents", (int)path.len, path.data);
    }
    String begun = { 0 };
    int64_t begun_at = 0;
    for (size_t i = 0; result == ERR_OK && i < events->count; i++) {
        const Node *event = events->items[i];
        String name = node_get_string(event, S("name"), S(""));
        String phase = node_get_string(event, S("ph"), S(""));
        int64_t duration = node_get_int(event, S("dur"), 0);
        if (str_equal(name, S("Total ExecuteCompiler"))) {
            unit->total = duration;
        } else if (str_equal(name, S("Total Frontend"))) {
            unit->frontend = duration;
        } else if (str_equal(name, S("Total Backend"))) {
            unit->backend = duration;
        } else if (str_equal(name, S("Source")) && !is_dependency(unit->source)) {
            String header = node_get_string(node_get(event, S("args")), S("detail"), S(""));
            int64_t at = node_get_int(event, S("ts"), 0);
            if (str_equal(phase, S("X"))) {
                add_header(arena, headers, header, duration);
            } else if (str_equal(phase, S("b"))) {
                begun = header;
                begun_at = at;
            } else if (str_equal(phase, S("e")) && begun.len > 0) {
                add_header(arena, headers, begun, at - begun_at);
                begun = (String){ 0 };
            }
        }
    }
    arena_release(mark);
    return result;
}

static int compare_units(const void *context, const void *a, const void *b)
{
    const Unit *x = a;
    const Unit *y = b;
    if (x->total != y->total) {
        return x->total > y->total ? -1 : 1;
    }
    return str_compare(x->source, y->source);
}

static int compare_headers(const void *context, const void *a, const void *b)
{
    const Header *x = a;
    const Header *y = b;
    if (x->total != y->total) {
        return x->total > y->total ? -1 : 1;
    }
    return str_compare(x->path, y->path);
}

static void print_table(const char *heading, const Table *table)
{
    String text = table_format(table);
    printf("\n%s\n%.*s", heading, (int)text.len, text.data);
}

static const Node *find_step(const Node *build, String name)
{
    const Node *steps = node_get(build, S("steps"));
    for (size_t i = 0; steps != nullptr && i < steps->count; i++) {
        if (str_equal(node_get_string(steps->items[i], S("name"), S("")), name)) {
            return steps->items[i];
        }
    }
    return nullptr;
}

static double step_seconds(const Node *step)
{
    const Node *value = node_get(step, S("seconds"));
    if (value == nullptr) {
        return 0;
    }
    return value->kind == NODE_FLOAT ? value->number : (double)value->integer;
}

// print_builds prints a row per step of the first build and a column per build.
static void print_builds(Arena *arena, const Node *builds)
{
    const Node *steps = node_get(builds->items[0], S("steps"));
    Table table = table_create(arena);
    String *header = arena_push(arena, (builds->count + 1) * sizeof *header);
    header[0] = S("");
    for (size_t b = 0; b < builds->count; b++) {
        header[b + 1] = node_get_string(builds->items[b], S("name"), S("?"));
    }
    table_row(&table, builds->count + 1, header);
    double *totals = arena_push(arena, builds->count * sizeof *totals);
    int64_t *units = arena_push(arena, builds->count * sizeof *units);
    for (size_t s = 0; steps != nullptr && s < steps->count; s++) {
        String name = node_get_string(steps->items[s], S("name"), S("?"));
        String *row = arena_push(arena, (builds->count + 1) * sizeof *row);
        row[0] = name;
        for (size_t b = 0; b < builds->count; b++) {
            const Node *step = find_step(builds->items[b], name);
            row[b + 1] = step != nullptr ? seconds(arena, step_seconds(step)) : S("-");
            totals[b] += step_seconds(step);
            units[b] += node_get_int(step, S("units"), 0);
        }
        table_row(&table, builds->count + 1, row);
    }
    String *total_row = arena_push(arena, (builds->count + 1) * sizeof *total_row);
    String *units_row = arena_push(arena, (builds->count + 1) * sizeof *units_row);
    total_row[0] = S("Total");
    units_row[0] = S("Units compiled");
    for (size_t b = 0; b < builds->count; b++) {
        total_row[b + 1] = seconds(arena, totals[b]);
        units_row[b + 1] = str_format(arena, "%lld", (long long)units[b]);
    }
    table_row(&table, builds->count + 1, total_row);
    table_row(&table, builds->count + 1, units_row);
    print_table("Wall time of each build", &table);
}

static void print_compile_time(Arena *arena, const Unit *units, size_t count)
{
    Table table = table_create(arena);
    table_row(&table, 5, (String[]){ S(""), S("units"), S("total"), S("frontend"), S("backend") });
    for (int dependencies = 0; dependencies <= 1; dependencies++) {
        size_t matching = 0;
        Unit sum = { 0 };
        for (size_t i = 0; i < count; i++) {
            if (is_dependency(units[i].source) == (dependencies == 1)) {
                matching++;
                sum.total += units[i].total;
                sum.frontend += units[i].frontend;
                sum.backend += units[i].backend;
            }
        }
        String row[] = {
            dependencies == 1 ? S("Dependencies") : S("Own code"), str_format(arena, "%zu", matching),
            trace_seconds(arena, sum.total), trace_seconds(arena, sum.frontend), trace_seconds(arena, sum.backend),
        };
        table_row(&table, countof(row), row);
    }
    print_table("Compile time, summed over units", &table);
}

static void print_slowest_units(Arena *arena, Arena *scratch, Unit *units, size_t count)
{
    size_t top = sort_top(scratch, units, count, sizeof *units, TOP_COUNT, compare_units, nullptr);
    Table table = table_create(arena);
    table_row(&table, 4, (String[]){ S("total"), S("frontend"), S("backend"), S("unit") });
    for (size_t i = 0; i < top; i++) {
        String row[] = {
            trace_seconds(arena, units[i].total), trace_seconds(arena, units[i].frontend),
            trace_seconds(arena, units[i].backend), units[i].source,
        };
        table_row(&table, countof(row), row);
    }
    print_table("Slowest units", &table);
}

static void print_costliest_headers(Arena *arena, Arena *scratch, const StrMap *headers)
{
    size_t count = strmap_count(headers);
    Header *sorted = arena_push(arena, (count + 1) * sizeof *sorted);
    StrMapIterator iterator = strmap_iterate(headers);
    String key;
    void *value;
    for (size_t i = 0; strmap_next(&iterator, &key, &value); i++) {
        sorted[i] = *(Header *)value;
    }
    size_t top = sort_top(scratch, sorted, count, sizeof *sorted, TOP_COUNT, compare_headers, nullptr);
    Table table = table_create(arena);
    table_row(&table, 3, (String[]){ S("total"), S("parses"), S("header") });
    for (size_t i = 0; i < top; i++) {
        String row[] = {
            trace_seconds(arena, sorted[i].total), str_format(arena, "%zu", sorted[i].parses), sorted[i].path,
        };
        table_row(&table, countof(row), row);
    }
    print_table("Costliest headers in own code, with what each includes; parses under 0.5ms are left out", &table);
}

// print_heading prints the project and what the report says of the compiler and the machine.
static void print_heading(Arena *arena, const Node *report)
{
    StringBuilder line = str_builder_create(arena, 256);
    String project = node_get_string(report, S("project"), S("?"));
    str_builder_append_format(&line, "Build profile of %.*s", (int)project.len, project.data);
    String compiler = node_get_string(report, S("compiler"), S(""));
    if (compiler.len > 0) {
        str_builder_append_format(&line, ": %.*s", (int)compiler.len, compiler.data);
    }
    String os = node_get_string(report, S("os"), S(""));
    String arch = node_get_string(report, S("arch"), S(""));
    if (os.len > 0) {
        str_builder_append_format(&line, ", %.*s %.*s", (int)os.len, os.data, (int)arch.len, arch.data);
    }
    int64_t cpus = node_get_int(report, S("cpus"), 0);
    if (cpus > 0) {
        str_builder_append_format(&line, ", %lld CPUs", (long long)cpus);
    }
    int64_t jobs = node_get_int(report, S("jobs"), 0);
    if (jobs > 0) {
        str_builder_append_format(&line, ", %lld jobs", (long long)jobs);
    }
    String text = str_builder_finish(&line);
    printf("%.*s\n", (int)text.len, text.data);
}

[[nodiscard]] static Error print_profile(Arena *arena, Arena *scratch, String report_path, Err *err)
{
    Node *report;
    Error result = read_json(arena, report_path, &report, err);
    if (result != ERR_OK) {
        return result;
    }
    const Node *builds = node_get(report, S("builds"));
    const Node *unit_list = node_get(report, S("units"));
    if (builds == nullptr || builds->kind != NODE_SEQUENCE || builds->count == 0 || unit_list == nullptr ||
        unit_list->kind != NODE_SEQUENCE) {
        return err_set(err, ERR_PARSE, "%.*s is not a report of ./nob profile", (int)report_path.len,
                       report_path.data);
    }
    int64_t version = node_get_int(report, S("version"), 0);
    if (version != REPORT_VERSION) {
        return err_set(err, ERR_UNSUPPORTED, "%.*s is a version %lld report, and this tool reads version %d",
                       (int)report_path.len, report_path.data, (long long)version, REPORT_VERSION);
    }

    Unit *units = arena_push(arena, (unit_list->count + 1) * sizeof *units);
    StrMap *headers = strmap_create(arena, 256);
    for (size_t i = 0; i < unit_list->count; i++) {
        units[i] = (Unit){ .source = node_get_string(unit_list->items[i], S("source"), S("")) };
        String trace = node_get_string(unit_list->items[i], S("trace"), S(""));
        result = read_trace(arena, scratch, trace, &units[i], headers, err);
        if (result != ERR_OK) {
            return result;
        }
    }

    print_heading(arena, report);
    print_builds(arena, builds);
    print_compile_time(arena, units, unit_list->count);
    print_slowest_units(arena, scratch, units, unit_list->count);
    print_costliest_headers(arena, scratch, headers);
    return ERR_OK;
}

static bool is_source(String argument)
{
    return str_ends_with(argument, S(".c")) || str_ends_with(argument, S(".m"));
}

// root_relative is path relative to root when it lies below it, and absolute otherwise.
static String root_relative(Arena *arena, String root, String path)
{
    String absolute = path_absolute(arena, path);
    String relative;
    return path_relative(root, absolute, &relative) ? relative : absolute;
}

[[nodiscard]] static Error append_to_log(Arena *arena, String root, String line, Err *err)
{
    String path = str_format(arena, "%.*s/%s/compiles.jsonl", (int)root.len, root.data, RECORD_DIR);
    int fd;
    Error result = file_open_append(path, &fd, err);
    if (result != ERR_OK) {
        return result;
    }
    // One write per line, to a file opened to append, so compiles running at once do not mix their lines.
    result = file_write(fd, line, err);
    file_close(fd);
    return result;
}

// run_as_compiler runs compiler with the arguments this program got, adding -ftime-trace when they compile
// one source, and logs a compile or a link. Other runs, such as --version, are not logged.
[[nodiscard]] static Error run_as_compiler(Arena *arena, String compiler, String root, int argc, char **argv,
                                          int *exit_code, Err *err)
{
    StringList command = { 0 };
    strlist_push(arena, &command, compiler);
    String source = { 0 };
    size_t sources = 0;
    bool links = false;
    for (int i = 1; i < argc; i++) {
        String argument = S(argv[i]);
        strlist_push(arena, &command, argument);
        bool output = strcmp(argv[i - 1], "-o") == 0;
        links = links || output;
        if (!output && is_source(argument)) {
            source = argument;
            sources++;
        }
    }
    int64_t started = clock_monotonic_ns();
    String trace = { 0 };
    if (sources == 1) {
        trace = str_format(arena, "%s/traces/%lld-%d.json", RECORD_DIR, (long long)started, process_id());
        strlist_push(arena, &command,
                     str_format(arena, "-ftime-trace=%.*s/%.*s", (int)root.len, root.data, (int)trace.len, trace.data));
    }
    Error result = process_run_interactive(arena, command, exit_code, err);
    int64_t ended = clock_monotonic_ns();
    if (result != ERR_OK || (sources == 0 && !links)) {
        return result;
    }
    StringBuilder line = str_builder_create(arena, 512);
    str_builder_append_format(&line, "{\"kind\":\"%s\",\"start\":%lld,\"end\":%lld,\"exit\":%d,\"source\":",
                              sources > 0 ? "compile" : "link", (long long)started, (long long)ended, *exit_code);
    json_append_quoted(&line, sources == 1 ? root_relative(arena, root, source) : S(""));
    str_builder_append(&line, S(",\"trace\":"));
    json_append_quoted(&line, trace);
    str_builder_append(&line, S("}\n"));
    return append_to_log(arena, root, str_builder_finish(&line), err);
}

typedef struct {
    int64_t start;
    int64_t end;
} Interval;

static int compare_intervals(const void *context, const void *a, const void *b)
{
    const Interval *x = a;
    const Interval *y = b;
    return x->start < y->start ? -1 : x->start > y->start;
}

// covered is how long at least one of the intervals ran.
static int64_t covered(Arena *scratch, Interval *intervals, size_t count)
{
    sort_stable(scratch, intervals, count, sizeof *intervals, compare_intervals, nullptr);
    int64_t total = 0;
    int64_t end = INT64_MIN;
    for (size_t i = 0; i < count; i++) {
        int64_t from = intervals[i].start > end ? intervals[i].start : end;
        if (intervals[i].end > from) {
            total += intervals[i].end - from;
            end = intervals[i].end;
        }
    }
    return total;
}

static Node *int_node(Arena *arena, int64_t value)
{
    Node *node = node_create(arena, NODE_INT);
    node->integer = value;
    return node;
}

static Node *step_node(Arena *arena, const char *name, int64_t nanoseconds, size_t units)
{
    Node *step = node_create(arena, NODE_MAPPING);
    node_put(arena, step, S("name"), node_scalar(arena, NODE_STRING, S(name)));
    Node *seconds_value = node_create(arena, NODE_FLOAT);
    seconds_value->number = (double)nanoseconds / 1e9;
    node_put(arena, step, S("seconds"), seconds_value);
    node_put(arena, step, S("units"), int_node(arena, (int64_t)units));
    return step;
}

// write_recording turns the log of a recorded build that took total nanoseconds into a report: one build,
// named after its command, whose steps are the time compiling, the time only linking, and the time no
// compiler ran, such as fetching, checking and archiving.
[[nodiscard]] static Error write_recording(Arena *arena, Arena *scratch, String root, String compiler, String name,
                                           int64_t total, String report_path, Err *err)
{
    String log;
    Error result = file_read_all(arena, str_format(arena, "%.*s/%s/compiles.jsonl", (int)root.len, root.data, RECORD_DIR),
                                 &log, err);
    if (result != ERR_OK) {
        return result;
    }
    StringList lines = strlist_from_lines(arena, log);
    Interval *compiles = arena_push(arena, (lines.count + 1) * sizeof *compiles);
    Interval *runs = arena_push(arena, (lines.count + 1) * sizeof *runs);
    size_t compile_count = 0;
    size_t run_count = 0;
    Node *units = node_create(arena, NODE_SEQUENCE);
    for (size_t i = 0; i < lines.count; i++) {
        Node *entry;
        if (lines.items[i].len == 0) {
            continue;
        }
        result = json_parse(arena, lines.items[i], &entry, err);
        if (result != ERR_OK) {
            return err_wrap(err, result, "the log of compiles");
        }
        Interval run = { node_get_int(entry, S("start"), 0), node_get_int(entry, S("end"), 0) };
        runs[run_count++] = run;
        if (!str_equal(node_get_string(entry, S("kind"), S("")), S("compile"))) {
            continue;
        }
        compiles[compile_count++] = run;
        String trace = node_get_string(entry, S("trace"), S(""));
        if (trace.len > 0 && node_get_int(entry, S("exit"), 1) == 0) {
            Node *unit = node_create(arena, NODE_MAPPING);
            node_put(arena, unit, S("source"), node_scalar(arena, NODE_STRING, node_get_string(entry, S("source"), S(""))));
            node_put(arena, unit, S("trace"), node_scalar(arena, NODE_STRING, trace));
            node_append(arena, units, unit);
        }
    }
    int64_t compiling = covered(scratch, compiles, compile_count);
    int64_t in_compiler = covered(scratch, runs, run_count);

    Node *steps = node_create(arena, NODE_SEQUENCE);
    node_append(arena, steps, step_node(arena, "Compile", compiling, compile_count));
    node_append(arena, steps, step_node(arena, "Link", in_compiler - compiling, 0));
    node_append(arena, steps, step_node(arena, "Outside the compiler", total - in_compiler, 0));
    Node *build = node_create(arena, NODE_MAPPING);
    node_put(arena, build, S("name"), node_scalar(arena, NODE_STRING, name));
    node_put(arena, build, S("steps"), steps);
    Node *builds = node_create(arena, NODE_SEQUENCE);
    node_append(arena, builds, build);

    Node *report = node_create(arena, NODE_MAPPING);
    node_put(arena, report, S("version"), int_node(arena, REPORT_VERSION));
    node_put(arena, report, S("project"), node_scalar(arena, NODE_STRING, path_base(root)));
    node_put(arena, report, S("compiler"), node_scalar(arena, NODE_STRING, compiler));
    node_put(arena, report, S("builds"), builds);
    node_put(arena, report, S("units"), units);
    return file_write_all(report_path, json_encode(arena, report), 0644, err);
}

// record runs command with $CC set to this program and writes what it compiled to the report at report_path.
[[nodiscard]] static Error record(Arena *arena, Arena *scratch, StringList command, String report_path, Err *err)
{
    String compiler;
    if (!env_get(arena, S("CC"), &compiler) || compiler.len == 0) {
        compiler = S("cc");
    }
    StringList version_command = { 0 };
    strlist_push(arena, &version_command, compiler);
    strlist_push(arena, &version_command, S("--version"));
    ProcessResult version;
    Error result = process_run(arena, version_command, S(""), &version, err);
    if (result != ERR_OK) {
        return result;
    }
    String compiler_name = str_first_line(version.stdout_text);
    if (!str_contains(compiler_name, S("clang"))) {
        return err_set(err, ERR_UNSUPPORTED,
                       "recording needs clang's -ftime-trace, and %.*s is \"%.*s\". Set CC to a clang",
                       (int)compiler.len, compiler.data, (int)compiler_name.len, compiler_name.data);
    }
    String self;
    result = process_executable_path(arena, &self, err);
    if (result != ERR_OK) {
        return result;
    }
    String root = path_absolute(arena, S("."));
    String directory = path_join(arena, root, S(RECORD_DIR));
    result = dir_remove_all(directory, err);
    if (result == ERR_OK) {
        result = dir_create_all(path_join(arena, directory, S("traces")), 0755, err);
    }
    if (result == ERR_OK) {
        result = file_write_all(path_join(arena, directory, S("compiles.jsonl")), S(""), 0644, err);
    }
    if (result == ERR_OK) {
        result = env_set(S("CC"), self, err);
    }
    if (result == ERR_OK) {
        result = env_set(S(ENV_COMPILER), compiler, err);
    }
    if (result == ERR_OK) {
        result = env_set(S(ENV_ROOT), root, err);
    }
    if (result != ERR_OK) {
        return result;
    }
    String name = str_join(arena, command, S(" "));
    int64_t started = clock_monotonic_ns();
    int exit_code;
    result = process_run_interactive(arena, command, &exit_code, err);
    int64_t total = clock_monotonic_ns() - started;
    if (result != ERR_OK) {
        return result;
    }
    if (exit_code != 0) {
        return err_set(err, ERR_PLATFORM, "%.*s failed with status %d", (int)name.len, name.data, exit_code);
    }
    return write_recording(arena, scratch, root, compiler_name, name, total, report_path, err);
}

int main(int argc, char **argv)
{
    Arena *arena = arena_create(0);
    Arena *scratch = arena_create(0);
    Err err = { 0 };
    String compiler;
    String root;
    if (env_get(arena, S(ENV_COMPILER), &compiler) && env_get(arena, S(ENV_ROOT), &root)) {
        int exit_code = 1;
        if (run_as_compiler(arena, compiler, root, argc, argv, &exit_code, &err) != ERR_OK) {
            fprintf(stderr, "build-profile: %s\n", err.msg);
            exit_code = 1;
        }
        return exit_code;
    }
    if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        fputs(HELP, stdout);
        return 0;
    }
    Error result;
    if (argc >= 2 && strcmp(argv[1], "record") == 0) {
        int first = argc > 2 && strcmp(argv[2], "--") == 0 ? 3 : 2;
        if (first >= argc) {
            fprintf(stderr, "error: record needs the command of a build\n%s", USAGE);
            return 2;
        }
        StringList command = { 0 };
        for (int i = first; i < argc; i++) {
            strlist_push(arena, &command, S(argv[i]));
        }
        String report = str_format(arena, "%s/report.json", RECORD_DIR);
        result = record(arena, scratch, command, report, &err);
        if (result == ERR_OK) {
            result = print_profile(arena, scratch, report, &err);
        }
        if (result != ERR_OK) {
            fprintf(stderr, "error: %s\n", err.msg);
        }
    } else if (argc == 2) {
        result = print_profile(arena, scratch, S(argv[1]), &err);
        if (result != ERR_OK) {
            fprintf(stderr, "error: %s. Run ./nob profile or build-profile record to write a report.\n", err.msg);
        }
    } else {
        fprintf(stderr, "error: expected a report, or record and a command\n%s", USAGE);
        return 2;
    }
    arena_destroy(scratch);
    arena_destroy(arena);
    return result == ERR_OK ? 0 : 1;
}
