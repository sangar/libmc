#include "s3_reply.h"

#include "mc/encoding/xml.h"
#include "mc/net/s3_request.h"
#include "mc/text/fmt.h"

static int64_t digits(String s, size_t start, size_t end)
{
    uint64_t value = 0;
    return str_parse_u64(str_slice(s, start, end), &value) ? (int64_t)value : 0;
}

static int64_t unix_ns(int64_t year, int64_t month, int64_t day, int64_t hour, int64_t minute, int64_t second)
{
    int64_t days = civil_to_days((CivilDate){ .year = year, .month = (unsigned)month, .day = (unsigned)day });
    return (((days * 24 + hour) * 60 + minute) * 60 + second) * NS_PER_SECOND;
}

// parse_iso8601 reads 2024-03-13T10:00:00.123Z, as ListObjectsV2 writes LastModified; 0 when it is not that.
static int64_t parse_iso8601(String s)
{
    if (s.len < 19 || s.data[4] != '-' || s.data[7] != '-' || s.data[10] != 'T') {
        return 0;
    }
    int64_t ns = unix_ns(digits(s, 0, 4), digits(s, 5, 7), digits(s, 8, 10), digits(s, 11, 13), digits(s, 14, 16),
                         digits(s, 17, 19));
    if (s.len > 20 && s.data[19] == '.') {
        int64_t scale = NS_PER_SECOND;
        for (size_t i = 20; i < s.len && s.data[i] >= '0' && s.data[i] <= '9' && scale > 1; i++) {
            scale /= 10;
            ns += (s.data[i] - '0') * scale;
        }
    }
    return ns;
}

int64_t s3_http_date(Arena *arena, String s)
{
    static const char *const MONTHS[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    StringList fields = str_fields(arena, s);
    if (fields.count < 5 || fields.items[4].len != 8) {
        return 0;
    }
    int64_t month = 0;
    for (size_t i = 0; i < countof(MONTHS); i++) {
        if (str_equal(fields.items[2], S(MONTHS[i]))) {
            month = (int64_t)i + 1;
        }
    }
    if (month == 0) {
        return 0;
    }
    String clock = fields.items[4];
    return unix_ns(digits(fields.items[3], 0, 4), month, digits(fields.items[1], 0, 2), digits(clock, 0, 2),
                   digits(clock, 3, 5), digits(clock, 6, 8));
}

// xml_text returns the text of the first element called name in events[from, to), or "" when it is absent or empty.
static String xml_text(const XmlEvents *events, size_t from, size_t to, String name)
{
    for (size_t i = from; i < to; i++) {
        if (events->items[i].kind == XML_EVENT_START && str_equal(events->items[i].name, name)) {
            bool has_text = i + 1 < to && events->items[i + 1].kind == XML_EVENT_TEXT;
            return has_text ? events->items[i + 1].text : S("");
        }
    }
    return S("");
}

String s3_xml_find(Arena *arena, String body, String name)
{
    XmlEvents events = { 0 };
    if (body.len == 0 || xml_parse(arena, body, &events, nullptr) != ERR_OK) {
        return S("");
    }
    return xml_text(&events, 0, events.count, name);
}

String s3_strip_quotes(String s)
{
    if (s.len >= 2 && s.data[0] == '"' && s.data[s.len - 1] == '"') {
        return str_slice(s, 1, s.len - 1);
    }
    return s;
}

// read_document parses body and checks that its root element is root.
[[nodiscard]] static Error read_document(Arena *arena, String body, String root, XmlEvents *events, Err *err)
{
    Error e = xml_parse(arena, body, events, err);
    if (e == ERR_OK && !str_equal(events->items[0].name, root)) {
        e = err_set(err, ERR_PARSE, "%.*s instead of %.*s", (int)events->items[0].name.len, events->items[0].name.data,
                    (int)root.len, root.data);
    }
    return e;
}

static bool starts(const XmlEvent *event, String name)
{
    return event->kind == XML_EVENT_START && str_equal(event->name, name);
}

// element_end returns the index of the end tag of the element called name that starts at events[start].
static size_t element_end(const XmlEvents *events, size_t start, String name)
{
    size_t end = start + 1;
    while (events->items[end].kind != XML_EVENT_END || !str_equal(events->items[end].name, name)) {
        end++;
    }
    return end;
}

static S3Object read_object(const XmlEvents *events, size_t from, size_t to)
{
    int64_t size = 0;
    (void)str_parse_i64(xml_text(events, from, to, S("Size")), &size);
    return (S3Object){
        .key = xml_text(events, from, to, S("Key")),
        .size = size,
        .etag = s3_strip_quotes(xml_text(events, from, to, S("ETag"))),
        .last_modified_ns = parse_iso8601(xml_text(events, from, to, S("LastModified"))),
        .content_type = S(""),
    };
}

Error s3_read_list(Arena *arena, String body, S3ListPage *page, Err *err)
{
    *page = (S3ListPage){ .next_token = S("") };
    XmlEvents events = { 0 };
    Error e = read_document(arena, body, S("ListBucketResult"), &events, err);
    if (e != ERR_OK) {
        return err_wrap(err, e, "s3: list");
    }
    bool truncated = false;
    String next_token = S("");
    S3ObjectList *objects = &page->objects;
    for (size_t i = 1; i < events.count; i++) {
        const XmlEvent *event = &events.items[i];
        if (starts(event, S("Contents"))) {
            size_t end = element_end(&events, i, S("Contents"));
            objects->items = arena_grow(arena, objects->items, &objects->capacity, objects->count, sizeof(S3Object));
            objects->items[objects->count++] = read_object(&events, i, end);
            i = end;
        } else if (starts(event, S("CommonPrefixes"))) {
            size_t end = element_end(&events, i, S("CommonPrefixes"));
            strlist_push(arena, &page->prefixes, xml_text(&events, i, end, S("Prefix")));
            i = end;
        } else if (starts(event, S("IsTruncated"))) {
            truncated = str_equal(xml_text(&events, i, i + 2, S("IsTruncated")), S("true"));
        } else if (starts(event, S("NextContinuationToken"))) {
            next_token = xml_text(&events, i, i + 2, S("NextContinuationToken"));
        }
    }
    if (truncated && next_token.len == 0) {
        return err_set(err, ERR_PARSE, "s3: list: a truncated page without NextContinuationToken");
    }
    page->next_token = truncated ? next_token : S("");
    return ERR_OK;
}

Error s3_read_buckets(Arena *arena, String body, S3BucketList *buckets, Err *err)
{
    *buckets = (S3BucketList){ 0 };
    XmlEvents events = { 0 };
    Error e = read_document(arena, body, S("ListAllMyBucketsResult"), &events, err);
    if (e != ERR_OK) {
        return err_wrap(err, e, "s3: list buckets");
    }
    for (size_t i = 1; i < events.count; i++) {
        if (!starts(&events.items[i], S("Bucket"))) {
            continue;
        }
        size_t end = element_end(&events, i, S("Bucket"));
        buckets->items = arena_grow(arena, buckets->items, &buckets->capacity, buckets->count, sizeof(S3Bucket));
        buckets->items[buckets->count++] = (S3Bucket){
            .name = xml_text(&events, i, end, S("Name")),
            .created_ns = parse_iso8601(xml_text(&events, i, end, S("CreationDate"))),
        };
        i = end;
    }
    return ERR_OK;
}

bool s3_read_failure(Arena *arena, String body, S3Failure *failure)
{
    *failure = (S3Failure){ .code = s3_xml_find(arena, body, S("Code")), .message = s3_xml_find(arena, body, S("Message")) };
    return failure->code.len > 0;
}
