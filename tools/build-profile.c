// build-profile prints where the time of a build goes, from the report ./nob profile writes: how long
// each step of each build took and, from the -ftime-trace clang wrote for each unit, the compile time of
// the project's own code and of its dependencies, the slowest units, and the headers that cost the own
// code the most to parse.

#include <stdio.h>
#include <string.h>

#include "mc/container/sort.h"
#include "mc/container/strmap.h"
#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/encoding/json.h"
#include "mc/encoding/node.h"
#include "mc/platform/platform.h"
#include "mc/text/str.h"
#include "mc/text/table.h"

static const char USAGE[] = "usage: build-profile REPORT\n";
static const char HELP[] = "Print where the time of a build goes, from the report ./nob profile writes.\n"
                           "\n"
                           "usage: build-profile REPORT\n"
                           "\n"
                           "example:\n"
                           "  out/profile/build-profile out/profile/report.json\n";

enum { TOP_COUNT = 10, REPORT_VERSION = 1 };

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

    String project = node_get_string(report, S("project"), S("?"));
    String compiler = node_get_string(report, S("compiler"), S("?"));
    String os = node_get_string(report, S("os"), S("?"));
    String arch = node_get_string(report, S("arch"), S("?"));
    printf("Build profile of %.*s: %.*s, %.*s %.*s, %lld CPUs, %lld jobs\n", (int)project.len, project.data,
           (int)compiler.len, compiler.data, (int)os.len, os.data, (int)arch.len, arch.data,
           (long long)node_get_int(report, S("cpus"), 0), (long long)node_get_int(report, S("jobs"), 0));
    print_builds(arena, builds);
    print_compile_time(arena, units, unit_list->count);
    print_slowest_units(arena, scratch, units, unit_list->count);
    print_costliest_headers(arena, scratch, headers);
    return ERR_OK;
}

int main(int argc, char **argv)
{
    if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        fputs(HELP, stdout);
        return 0;
    }
    if (argc != 2) {
        fprintf(stderr, "error: expected the path of one report\n%s", USAGE);
        return 2;
    }
    Arena *arena = arena_create(0);
    Arena *scratch = arena_create(0);
    Err err = { 0 };
    Error result = print_profile(arena, scratch, S(argv[1]), &err);
    if (result != ERR_OK) {
        fprintf(stderr, "error: %s. Run ./nob profile to write a report.\n", err.msg);
    }
    arena_destroy(scratch);
    arena_destroy(arena);
    return result == ERR_OK ? 0 : 1;
}
