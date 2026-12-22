#include "test.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mc/crypto/sha256.h"
#include "mc/net/s3.h"
#include "mc/net/s3_request.h"
#include "mc/net/sigv4_verify.h"
#include "mc/platform/platform.h"
#include "mc/text/path.h"

// The tests run the client against a small S3 in a thread of this process,
// over plain HTTP: one bucket, path-style, objects and multipart uploads in
// memory, list pages of two keys. It checks each request's signature with
// mc/net/sigv4_verify.h; set LIBMC_S3_ENDPOINT and LIBMC_S3_BUCKET, with credentials as
// s3_credentials_from_environment finds them, to also run against a real store.

enum { MAX_OBJECTS = 32, MAX_PARTS = 16, LIST_PAGE = 2 };

static const char BUCKET[] = "bucket";
static const char ACCESS_KEY[] = "AKIDTEST";

typedef struct FakeObject {
    String key;
    String body;
    String content_type;
    // headers are the object's x-amz-meta-* lines, "name: value\r\n" each, as they go back out.
    String headers;
} FakeObject;

typedef struct FakeUpload {
    String id;
    String key;
    String parts[MAX_PARTS];
    String headers;
} FakeUpload;

typedef struct FakeS3 {
    int listener;
    String address;
    atomic_bool stopping;
    Thread thread;
    // arena holds the objects; only the server thread touches it while it runs.
    Arena *arena;
    FakeObject objects[MAX_OBJECTS];
    size_t object_count;
    FakeUpload uploads[4];
    size_t upload_count;
    bool bucket_exists;
    // failures makes that many requests answer 503 before the next succeeds.
    atomic_int failures;
    // failing_parts makes every upload of a part answer 503.
    atomic_bool failing_parts;
    atomic_int requests;
    atomic_int unsigned_requests;
    atomic_int aborted_uploads;
} FakeS3;

typedef struct FakeRequest {
    String method;
    String path;
    String query;
    String head;
    String body;
} FakeRequest;

static bool read_exactly(int fd, char *buffer, size_t length)
{
    size_t done = 0;
    while (done < length) {
        size_t got = 0;
        if (net_receive(fd, buffer + done, length - done, &got, nullptr) != ERR_OK || got == 0) {
            return false;
        }
        done += got;
    }
    return true;
}

static bool request_header_value(String head, const char *name, String *value)
{
    String rest = head;
    while (rest.len > 0) {
        String line = str_trim(str_first_line(rest));
        rest = str_slice(rest, str_first_line(rest).len + 1, rest.len);
        String line_name = { 0 };
        String line_value = { 0 };
        if (str_cut(line, ':', &line_name, &line_value) && str_equal_ignore_case(str_trim(line_name), S(name))) {
            *value = str_trim(line_value);
            return true;
        }
    }
    return false;
}

// read_fake_request reads the head, answers Expect: 100-continue, then reads a Content-Length body.
static bool read_fake_request(Arena *arena, int fd, FakeRequest *request)
{
    StringBuilder head = str_builder_create(arena, 1024);
    while (!str_ends_with((String){ head.data, head.len }, S("\r\n\r\n"))) {
        char c = 0;
        if (!read_exactly(fd, &c, 1)) {
            return false;
        }
        str_builder_append_char(&head, c);
    }
    request->head = str_builder_finish(&head);
    String line = str_first_line(request->head);
    String target = { 0 };
    String rest = { 0 };
    str_cut(line, ' ', &request->method, &rest);
    str_cut(rest, ' ', &target, &rest);
    str_cut(target, '?', &request->path, &request->query);
    String value = { 0 };
    uint64_t length = 0;
    if (request_header_value(request->head, "Expect", &value) && str_equal_ignore_case(value, S("100-continue"))) {
        (void)net_send(fd, S("HTTP/1.1 100 Continue\r\n\r\n"), nullptr);
    }
    if (request_header_value(request->head, "Content-Length", &value) && str_parse_u64(value, &length) && length > 0) {
        char *body = arena_push(arena, (size_t)length + 1);
        if (!read_exactly(fd, body, (size_t)length)) {
            return false;
        }
        request->body = (String){ body, (size_t)length };
    } else {
        request->body = S("");
    }
    return true;
}

static int hex_digit(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static String percent_decode(Arena *arena, String s)
{
    StringBuilder out = str_builder_create(arena, s.len);
    for (size_t i = 0; i < s.len; i++) {
        if (s.data[i] == '%' && i + 2 < s.len && hex_digit(s.data[i + 1]) >= 0 && hex_digit(s.data[i + 2]) >= 0) {
            str_builder_append_char(&out, (char)(hex_digit(s.data[i + 1]) * 16 + hex_digit(s.data[i + 2])));
            i += 2;
        } else {
            str_builder_append_char(&out, s.data[i]);
        }
    }
    return str_builder_finish(&out);
}

// parameter finds name in an encoded query and decodes its value.
static bool parameter(Arena *arena, String query, const char *name, String *value)
{
    StringList pairs = str_split(arena, query, '&');
    for (size_t i = 0; i < pairs.count; i++) {
        String key = { 0 };
        String encoded = { 0 };
        str_cut(pairs.items[i], '=', &key, &encoded);
        if (str_equal(key, S(name))) {
            *value = percent_decode(arena, encoded);
            return true;
        }
    }
    return false;
}

static String fake_reply(Arena *arena, int status, String headers, String body)
{
    return str_format(arena, "HTTP/1.1 %d Fake\r\nContent-Length: %zu\r\nConnection: close\r\n%.*s\r\n%.*s", status,
                      body.len, (int)headers.len, headers.data, (int)body.len, body.data);
}

static String error_reply(Arena *arena, int status, const char *code)
{
    String body = str_format(arena, "<?xml version=\"1.0\"?><Error><Code>%s</Code><Message>%s happened</Message></Error>",
                             code, code);
    return fake_reply(arena, status, S("Content-Type: application/xml\r\n"), body);
}

static FakeObject *find_object(FakeS3 *s3, String key)
{
    for (size_t i = 0; i < s3->object_count; i++) {
        if (str_equal(s3->objects[i].key, key)) {
            return &s3->objects[i];
        }
    }
    return nullptr;
}

static void store_object(FakeS3 *s3, String key, String body, String content_type, String headers)
{
    FakeObject *object = find_object(s3, key);
    if (object == nullptr && s3->object_count < MAX_OBJECTS) {
        object = &s3->objects[s3->object_count++];
    }
    if (object != nullptr) {
        *object = (FakeObject){
            .key = str_copy(s3->arena, key),
            .body = str_copy(s3->arena, body),
            .content_type = str_copy(s3->arena, content_type),
            .headers = str_copy(s3->arena, headers),
        };
    }
}

// metadata_lines picks the x-amz-meta-* headers of a request.
static String metadata_lines(Arena *arena, String head)
{
    StringBuilder out = str_builder_create(arena, 128);
    StringList lines = str_split(arena, head, '\n');
    for (size_t i = 0; i < lines.count; i++) {
        String line = str_trim(lines.items[i]);
        if (str_starts_with(line, S("x-amz-meta-"))) {
            str_builder_append_format(&out, "%.*s\r\n", (int)line.len, line.data);
        }
    }
    return str_builder_finish(&out);
}

static int compare_objects(const void *a, const void *b)
{
    return str_compare(((const FakeObject *)a)->key, ((const FakeObject *)b)->key);
}

static String list_objects(FakeS3 *s3, Arena *arena, String query)
{
    String prefix = S("");
    String token = S("0");
    (void)parameter(arena, query, "prefix", &prefix);
    (void)parameter(arena, query, "continuation-token", &token);
    qsort(s3->objects, s3->object_count, sizeof *s3->objects, compare_objects);
    uint64_t skip = 0;
    (void)str_parse_u64(token, &skip);
    StringBuilder body = str_builder_create(arena, 1024);
    str_builder_append(&body, S("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult>"));
    size_t matched = 0;
    size_t listed = 0;
    bool truncated = false;
    for (size_t i = 0; i < s3->object_count; i++) {
        FakeObject *object = &s3->objects[i];
        if (!str_starts_with(object->key, prefix) || matched++ < skip) {
            continue;
        }
        if (listed == LIST_PAGE) {
            truncated = true;
            break;
        }
        listed++;
        String key = str_replace_all(arena, object->key, S("&"), S("&amp;"));
        str_builder_append_format(&body,
                                  "<Contents><Key>%.*s</Key><LastModified>2024-03-13T10:00:00.250Z</LastModified>"
                                  "<ETag>&quot;etag-%.*s&quot;</ETag><Size>%zu</Size></Contents>",
                                  (int)key.len, key.data, (int)key.len, key.data, object->body.len);
    }
    str_builder_append_format(&body, "<IsTruncated>%s</IsTruncated>", truncated ? "true" : "false");
    if (truncated) {
        str_builder_append_format(&body, "<NextContinuationToken>%zu</NextContinuationToken>", (size_t)skip + LIST_PAGE);
    }
    str_builder_append(&body, S("</ListBucketResult>"));
    return fake_reply(arena, 200, S("Content-Type: application/xml\r\n"), str_builder_finish(&body));
}

static FakeUpload *find_upload(FakeS3 *s3, Arena *arena, String query)
{
    String id = { 0 };
    if (!parameter(arena, query, "uploadId", &id)) {
        return nullptr;
    }
    for (size_t i = 0; i < s3->upload_count; i++) {
        if (str_equal(s3->uploads[i].id, id)) {
            return &s3->uploads[i];
        }
    }
    return nullptr;
}

static String handle_upload(FakeS3 *s3, Arena *arena, const FakeRequest *request, String key)
{
    String ignored = { 0 };
    if (str_equal(request->method, S("POST")) && parameter(arena, request->query, "uploads", &ignored)) {
        if (s3->upload_count == countof(s3->uploads)) {
            return error_reply(arena, 500, "TooManyUploads");
        }
        FakeUpload *upload = &s3->uploads[s3->upload_count];
        *upload = (FakeUpload){
            .id = str_format(s3->arena, "upload-%zu", s3->upload_count),
            .key = str_copy(s3->arena, key),
            .headers = str_copy(s3->arena, metadata_lines(arena, request->head)),
        };
        s3->upload_count++;
        return fake_reply(arena, 200, S(""),
                     str_format(arena, "<InitiateMultipartUploadResult><UploadId>%.*s</UploadId>"
                                       "</InitiateMultipartUploadResult>",
                                (int)upload->id.len, upload->id.data));
    }
    FakeUpload *upload = find_upload(s3, arena, request->query);
    if (upload == nullptr) {
        return error_reply(arena, 404, "NoSuchUpload");
    }
    String number_text = { 0 };
    uint64_t number = 0;
    if (str_equal(request->method, S("PUT")) && parameter(arena, request->query, "partNumber", &number_text) &&
        str_parse_u64(number_text, &number) && number >= 1 && number <= MAX_PARTS) {
        if (atomic_load(&s3->failing_parts)) {
            return error_reply(arena, 503, "SlowDown");
        }
        upload->parts[number - 1] = str_copy(s3->arena, request->body);
        return fake_reply(arena, 200, str_format(arena, "ETag: \"part-%llu\"\r\n", (unsigned long long)number), S(""));
    }
    if (str_equal(request->method, S("DELETE"))) {
        atomic_fetch_add(&s3->aborted_uploads, 1);
        return fake_reply(arena, 204, S(""), S(""));
    }
    // Completing joins the parts the request names, in order.
    StringBuilder body = str_builder_create(arena, 1024);
    for (size_t i = 0; i < MAX_PARTS; i++) {
        String tag = str_format(arena, "<PartNumber>%zu</PartNumber><ETag>\"part-%zu\"</ETag>", i + 1, i + 1);
        if (str_contains(request->body, tag)) {
            str_builder_append(&body, upload->parts[i]);
        }
    }
    store_object(s3, upload->key, str_builder_finish(&body), S("binary/octet-stream"), upload->headers);
    return fake_reply(arena, 200, S(""),
                 S("<CompleteMultipartUploadResult><ETag>&quot;whole-3&quot;</ETag></CompleteMultipartUploadResult>"));
}

// signed_by_the_client checks the request's signature as S3 would, against
// the secret the tests give the client.
static bool signed_by_the_client(Arena *arena, const FakeRequest *request)
{
    StringList lines = str_split(arena, request->head, '\n');
    HttpHeader *headers = arena_push(arena, arena_size_mul(lines.count, sizeof *headers));
    size_t count = 0;
    for (size_t i = 1; i < lines.count; i++) {
        String name;
        String value;
        if (str_cut(str_trim(lines.items[i]), ':', &name, &value)) {
            headers[count++] = (HttpHeader){ name, str_trim(value) };
        }
    }
    SigV4Received received = { request->method, request->path, request->query, headers, count };
    SigV4Signature signature;
    SigV4Verified verified;
    return sigv4_read(arena, &received, &signature) == SIGV4_OK && str_equal(signature.access_key, S(ACCESS_KEY)) &&
           str_equal(signature.service, S("s3")) &&
           sigv4_verify(arena, &received, &signature, S("secret"), clock_wall_ns() / NS_PER_SECOND, &verified) ==
               SIGV4_OK;
}

static String handle(FakeS3 *s3, Arena *arena, const FakeRequest *request)
{
    atomic_fetch_add(&s3->requests, 1);
    if (!signed_by_the_client(arena, request)) {
        atomic_fetch_add(&s3->unsigned_requests, 1);
        return error_reply(arena, 403, "AccessDenied");
    }
    if (atomic_load(&s3->failures) > 0) {
        atomic_fetch_sub(&s3->failures, 1);
        return error_reply(arena, 503, "SlowDown");
    }
    String bucket_path = str_format(arena, "/%s", BUCKET);
    if (str_equal(request->path, bucket_path)) {
        if (str_equal(request->method, S("PUT"))) {
            bool existed = s3->bucket_exists;
            s3->bucket_exists = true;
            return existed ? error_reply(arena, 409, "BucketAlreadyOwnedByYou") : fake_reply(arena, 200, S(""), S(""));
        }
        return list_objects(s3, arena, request->query);
    }
    if (!str_starts_with(request->path, str_concat(arena, bucket_path, S("/")))) {
        return error_reply(arena, 404, "NoSuchBucket");
    }
    String key = percent_decode(arena, str_slice(request->path, bucket_path.len + 1, request->path.len));
    if (str_equal(key, S("forbidden"))) {
        return error_reply(arena, 403, "AccessDenied");
    }
    if (str_contains(request->query, S("upload"))) {
        return handle_upload(s3, arena, request, key);
    }
    FakeObject *object = find_object(s3, key);
    if (str_equal(request->method, S("PUT"))) {
        String content_type = S("binary/octet-stream");
        (void)request_header_value(request->head, "Content-Type", &content_type);
        store_object(s3, key, request->body, content_type, metadata_lines(arena, request->head));
        return fake_reply(arena, 200, str_format(arena, "ETag: \"etag-%.*s\"\r\n", (int)key.len, key.data), S(""));
    }
    if (str_equal(request->method, S("DELETE"))) {
        if (object != nullptr) {
            *object = s3->objects[--s3->object_count];
        }
        return fake_reply(arena, 204, S(""), S(""));
    }
    if (object == nullptr) {
        return str_equal(request->method, S("HEAD")) ? fake_reply(arena, 404, S(""), S("")) : error_reply(arena, 404, "NoSuchKey");
    }
    String headers = str_format(arena, "ETag: \"etag-%.*s\"\r\nContent-Type: %.*s\r\nLast-Modified: Wed, 13 Mar 2024 "
                                       "10:00:00 GMT\r\n%.*s",
                                (int)key.len, key.data, (int)object->content_type.len, object->content_type.data,
                                (int)object->headers.len, object->headers.data);
    if (str_equal(request->method, S("HEAD"))) {
        return str_format(arena, "HTTP/1.1 200 Fake\r\nContent-Length: %zu\r\nConnection: close\r\n%.*s\r\n",
                          object->body.len, (int)headers.len, headers.data);
    }
    return fake_reply(arena, 200, headers, object->body);
}

static void *serve_fake_s3(void *argument)
{
    FakeS3 *s3 = argument;
    while (!atomic_load(&s3->stopping)) {
        int client = -1;
        if (!net_accept(s3->listener, ACCEPT_POLL_MS, &client)) {
            continue;
        }
        (void)net_set_timeouts(client, 5000, nullptr);
        Arena *arena = arena_create(0);
        FakeRequest request = { 0 };
        if (read_fake_request(arena, client, &request)) {
            (void)net_send(client, handle(s3, arena, &request), nullptr);
        }
        net_close(client);
        arena_destroy(arena);
    }
    return nullptr;
}

static bool fake_start(Test *test, FakeS3 *s3)
{
    *s3 = (FakeS3){ .arena = arena_create(0) };
    atomic_init(&s3->stopping, false);
    atomic_init(&s3->failures, 0);
    atomic_init(&s3->failing_parts, false);
    atomic_init(&s3->requests, 0);
    atomic_init(&s3->unsigned_requests, 0);
    atomic_init(&s3->aborted_uploads, 0);
    return net_listen(S("127.0.0.1:0"), &s3->listener, nullptr) == ERR_OK &&
           net_local_address(test->arena, s3->listener, &s3->address, nullptr) == ERR_OK &&
           thread_start(&s3->thread, serve_fake_s3, s3, nullptr) == ERR_OK;
}

static void fake_stop(FakeS3 *s3)
{
    atomic_store(&s3->stopping, true);
    thread_join(&s3->thread);
    net_close(s3->listener);
    arena_destroy(s3->arena);
}

static S3Client *fake_client(Test *test, const FakeS3 *s3, int64_t part_size)
{
    S3Config config = {
        .endpoint = str_format(test->arena, "http://%.*s", (int)s3->address.len, s3->address.data),
        .region = S("eu-north-1"),
        .bucket = S(BUCKET),
        .path_style = true,
        .credentials = { .access_key = S(ACCESS_KEY), .secret_key = S("secret") },
        .part_size = part_size,
    };
    S3Client *client = nullptr;
    Err err = { 0 };
    test_check(test, s3_client_create(&config, &client, &err) == ERR_OK, err.msg);
    return client;
}

static void s3_stores_reads_and_removes_objects(Test *test)
{
    FakeS3 s3;
    test_check(test, fake_start(test, &s3), "starts the fake S3");
    S3Client *client = fake_client(test, &s3, 0);
    Err err = { 0 };
    test_check(test, s3_create_bucket(client, nullptr, test->arena, &err) == ERR_OK, err.msg);
    test_check(test, s3_create_bucket(client, nullptr, test->arena, &err) == ERR_OK, "a bucket already owned is fine");

    const HttpHeader metadata[] = { { S("SHA256"), S("abc") }, { S("mtime"), S("42") } };
    S3PutOptions options = { .metadata = { metadata, countof(metadata) }, .content_type = S("text/plain") };
    // Keys are bytes to S3: æ, ø and å in both cases, and å decomposed as macOS file names give it, stay distinct.
    String key = S("dir/a file+ÆØÅ æøå.txt");
    String decomposed = S("dir/a\xcc\x8a.txt");
    String composed = S("dir/\xc3\xa5.txt");
    String etag = { 0 };
    test_check(test, s3_put(client, nullptr, test->arena, key, S("hello"), &options, &etag, &err) == ERR_OK, err.msg);
    test_check_str(test, etag, S("etag-dir/a file+ÆØÅ æøå.txt"), "the ETag, without quotes, of a key that needs encoding");
    test_check(test, s3_put(client, nullptr, test->arena, decomposed, S("decomposed"), nullptr, &etag, &err) == ERR_OK &&
                         s3_put(client, nullptr, test->arena, composed, S("composed"), nullptr, &etag, &err) == ERR_OK,
               err.msg);
    String stored = { 0 };
    S3Object described = { 0 };
    test_check(test, s3_get(client, nullptr, test->arena, decomposed, &stored, &described, &err) == ERR_OK &&
                         str_equal(stored, S("decomposed")),
               "a decomposed å is its own key");
    test_check(test, s3_get(client, nullptr, test->arena, composed, &stored, &described, &err) == ERR_OK &&
                         str_equal(stored, S("composed")),
               "and a composed å another");

    String body = { 0 };
    S3Object object = { 0 };
    test_check(test, s3_get(client, nullptr, test->arena, key, &body, &object, &err) == ERR_OK, err.msg);
    test_check_str(test, body, S("hello"), "reads the body");
    test_check(test, object.size == 5, "the size");
    test_check_str(test, object.content_type, S("text/plain"), "the content type");
    String value = { 0 };
    test_check(test, s3_metadata_get(&object, S("sha256"), &value) && str_equal(value, S("abc")),
               "metadata names come back lowercase");
    test_check(test, s3_metadata_get(&object, S("MTIME"), &value) && str_equal(value, S("42")),
               "metadata is found ignoring case");

    test_check(test, s3_head(client, nullptr, test->arena, key, &object, &err) == ERR_OK, err.msg);
    test_check(test, object.size == 5 && object.metadata.count == 2, "HEAD describes the object");
    test_check(test, object.last_modified_ns == 1710324000LL * NS_PER_SECOND, "Last-Modified as Unix nanoseconds");

    test_check(test, s3_delete(client, nullptr, test->arena, key, &err) == ERR_OK, err.msg);
    test_check(test, s3_head(client, nullptr, test->arena, key, &object, &err) == ERR_NOT_FOUND, "HEAD of a missing key");
    test_check(test, s3_get(client, nullptr, test->arena, key, &body, &object, &err) == ERR_NOT_FOUND,
               "GET of a missing key");
    test_check(test, s3_delete(client, nullptr, test->arena, key, &err) == ERR_OK, "deleting a missing key");

    test_check(test, s3_put(client, nullptr, test->arena, S("forbidden"), S("x"), nullptr, &etag, &err) == ERR_NETWORK,
               "a refused request");
    test_check(test, str_contains(S(err.msg), S("HTTP 403 AccessDenied: AccessDenied happened")),
               "names S3's code and message");
    test_check(test, atomic_load(&s3.unsigned_requests) == 0, "every request was signed, and its signature checks out");
    s3_client_destroy(client);
    fake_stop(&s3);
}

static void s3_moves_files_in_parts(Test *test)
{
    FakeS3 s3;
    test_check(test, fake_start(test, &s3), "starts the fake S3");
    S3Client *client = fake_client(test, &s3, 16);
    Err err = { 0 };
    String dir = { 0 };
    test_check(test, dir_create_temp(test->arena, S("mc-s3-"), &dir, &err) == ERR_OK, err.msg);
    String source_path = path_join(test->arena, dir, S("source"));
    String content = S("0123456789abcdefghijklmnopqrstuvwxyzABCD");
    test_check(test, file_write_all(source_path, content, 0600, &err) == ERR_OK, err.msg);
    int source = -1;
    test_check(test, file_open_read(source_path, &source, &err) == ERR_OK, err.msg);
    const HttpHeader metadata[] = { { S("sha256"), S("big") } };
    S3PutOptions options = { .metadata = { metadata, countof(metadata) } };

    String etag = { 0 };
    test_check(test, s3_put_file(client, nullptr, test->arena, S("small"), source, 10, &options, &etag, &err) == ERR_OK,
               err.msg);
    test_check(test, s3_put_file(client, nullptr, test->arena, S("big"), source, (int64_t)content.len, &options, &etag,
                                 &err) == ERR_OK,
               err.msg);
    test_check_str(test, etag, S("whole-3"), "the multipart upload's ETag");

    String sink_path = path_join(test->arena, dir, S("sink"));
    int sink = -1;
    test_check(test, file_create(sink_path, 0600, &sink, &err) == ERR_OK, err.msg);
    test_check(test, file_write(sink, S("stale bytes, longer than the object"), &err) == ERR_OK, err.msg);
    S3Object object = { 0 };
    test_check(test, s3_get_file(client, nullptr, test->arena, S("big"), sink, &object, &err) == ERR_OK, err.msg);
    String downloaded = { 0 };
    test_check(test, file_read_all(test->arena, sink_path, &downloaded, &err) == ERR_OK, err.msg);
    test_check_str(test, downloaded, content, "three parts make the file again, replacing what the sink held");
    test_check(test, object.size == (int64_t)content.len, "the size of the download");
    String value = { 0 };
    test_check(test, s3_metadata_get(&object, S("sha256"), &value) && str_equal(value, S("big")),
               "the upload's metadata");
    test_check(test, s3_get_file(client, nullptr, test->arena, S("small"), sink, &object, &err) == ERR_OK, err.msg);
    test_check(test, file_read_all(test->arena, sink_path, &downloaded, &err) == ERR_OK, err.msg);
    test_check_str(test, downloaded, S("0123456789"), "a file below part_size goes in one request");

    // The first part fails every attempt, so the upload is aborted.
    atomic_store(&s3.failing_parts, true);
    test_check(test, s3_put_file(client, nullptr, test->arena, S("doomed"), source, (int64_t)content.len, &options,
                                 &etag, &err) == ERR_NETWORK,
               "a part that keeps failing fails the upload");
    test_check(test, atomic_load(&s3.aborted_uploads) == 1, "and aborts it");
    atomic_store(&s3.failing_parts, false);

    file_close(sink);
    file_close(source);
    test_check(test, dir_remove_all(dir, &err) == ERR_OK, err.msg);
    s3_client_destroy(client);
    fake_stop(&s3);
}

static void s3_lists_every_page(Test *test)
{
    FakeS3 s3;
    test_check(test, fake_start(test, &s3), "starts the fake S3");
    S3Client *client = fake_client(test, &s3, 0);
    Err err = { 0 };
    const char *const keys[] = { "a/1", "a/2", "a/3 & æøå", "a/4 ÆØÅ", "a/5", "b/1" };
    for (size_t i = 0; i < countof(keys); i++) {
        String etag = { 0 };
        test_check(test, s3_put(client, nullptr, test->arena, S(keys[i]), S(keys[i]), nullptr, &etag, &err) == ERR_OK,
                   err.msg);
    }
    S3ObjectList objects = { 0 };
    test_check(test, s3_list(client, nullptr, test->arena, S("a/"), &objects, &err) == ERR_OK, err.msg);
    test_check(test, objects.count == 5, "five keys over three pages");
    test_check_str(test, objects.count > 2 ? objects.items[2].key : S(""), S("a/3 & æøå"), "an escaped key");
    test_check_str(test, objects.count > 3 ? objects.items[3].key : S(""), S("a/4 ÆØÅ"), "upper case æ, ø and å");
    test_check_str(test, objects.count > 2 ? objects.items[2].etag : S(""), S("etag-a/3 & æøå"), "the ETag without quotes");
    test_check(test, objects.count > 2 && objects.items[2].size == (int64_t)strlen("a/3 & æøå"), "the size in bytes");
    test_check(test, objects.count > 0 && objects.items[0].last_modified_ns == 1710324000LL * NS_PER_SECOND + 250000000,
               "LastModified with its milliseconds");
    test_check(test, s3_list(client, nullptr, test->arena, S("c/"), &objects, &err) == ERR_OK && objects.count == 0,
               "an empty listing");
    s3_client_destroy(client);
    fake_stop(&s3);
}

static void s3_tries_again_and_stops(Test *test)
{
    FakeS3 s3;
    test_check(test, fake_start(test, &s3), "starts the fake S3");
    S3Client *client = fake_client(test, &s3, 0);
    Err err = { 0 };
    String etag = { 0 };
    atomic_store(&s3.failures, 1);
    test_check(test, s3_put(client, nullptr, test->arena, S("k"), S("v"), nullptr, &etag, &err) == ERR_OK,
               "a 503 is tried again");
    test_check(test, atomic_load(&s3.requests) == 2, "once");

    Cancel cancel;
    cancel_init(&cancel);
    cancel_request(&cancel);
    test_check(test, s3_put(client, &cancel, test->arena, S("k"), S("v"), nullptr, &etag, &err) == ERR_CANCELLED,
               "a cancelled run sends nothing");
    test_check(test, atomic_load(&s3.requests) == 2, "not a request more");
    cancel_destroy(&cancel);

    S3Config incomplete = { .bucket = S("b") };
    S3Client *refused = nullptr;
    test_check(test, s3_client_create(&incomplete, &refused, &err) == ERR_INVALID_ARGUMENT, "no credentials");
    S3Config ftp = { .bucket = S("b"), .credentials = { S("a"), S("s"), S("") }, .endpoint = S("ftp://host") };
    test_check(test, s3_client_create(&ftp, &refused, &err) == ERR_INVALID_ARGUMENT, "an endpoint that is not HTTP");
    s3_client_destroy(client);
    fake_stop(&s3);
}

// swap_environment sets name to value, or unsets it when value is null, and returns what it was.
static String swap_environment(Test *test, const char *name, const char *value, bool *was_set)
{
    String previous = { 0 };
    *was_set = env_get(test->arena, S(name), &previous);
    if (value != nullptr) {
        (void)env_set(S(name), S(value), nullptr);
    } else {
        env_unset(S(name));
    }
    return previous;
}

static void restore_environment(const char *name, String previous, bool was_set)
{
    if (was_set) {
        (void)env_set(S(name), previous, nullptr);
    } else {
        env_unset(S(name));
    }
}

static void s3_finds_credentials_like_the_aws_tools(Test *test)
{
    static const char *const NAMES[] = { "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
                                         "AWS_SHARED_CREDENTIALS_FILE" };
    String saved[countof(NAMES)];
    bool was_set[countof(NAMES)];
    for (size_t i = 0; i < countof(NAMES); i++) {
        saved[i] = swap_environment(test, NAMES[i], nullptr, &was_set[i]);
    }
    Err err = { 0 };
    String dir = { 0 };
    test_check(test, dir_create_temp(test->arena, S("mc-aws-"), &dir, &err) == ERR_OK, err.msg);
    String file = path_join(test->arena, dir, S("credentials"));
    test_check(test, file_write_all(file,
                                    S("[default]\naws_access_key_id = DEFAULTKEY\naws_secret_access_key = defaultsecret\n"
                                      "\n# comment\n[ work ]\naws_access_key_id=WORKKEY\naws_secret_access_key=worksecret\n"
                                      "aws_session_token = worktoken\n"),
                                    0600, &err) == ERR_OK,
               err.msg);
    (void)env_set(S("AWS_SHARED_CREDENTIALS_FILE"), file, nullptr);

    S3Credentials credentials = { 0 };
    test_check(test, s3_credentials_from_environment(test->arena, &credentials, &err) == ERR_OK, err.msg);
    test_check_str(test, credentials.access_key, S("DEFAULTKEY"), "the default profile");
    (void)env_set(S("AWS_PROFILE"), S("work"), nullptr);
    test_check(test, s3_credentials_from_environment(test->arena, &credentials, &err) == ERR_OK, err.msg);
    test_check_str(test, credentials.session_token, S("worktoken"), "the named profile, with its token");
    (void)env_set(S("AWS_PROFILE"), S("absent"), nullptr);
    test_check(test, s3_credentials_from_environment(test->arena, &credentials, &err) == ERR_NOT_FOUND,
               "a profile the file lacks");
    (void)env_set(S("AWS_ACCESS_KEY_ID"), S("ENVKEY"), nullptr);
    (void)env_set(S("AWS_SECRET_ACCESS_KEY"), S("envsecret"), nullptr);
    test_check(test, s3_credentials_from_environment(test->arena, &credentials, &err) == ERR_OK, err.msg);
    test_check(test, str_equal(credentials.access_key, S("ENVKEY")) && credentials.session_token.len == 0,
               "the environment comes first");

    test_check(test, dir_remove_all(dir, &err) == ERR_OK, err.msg);
    for (size_t i = 0; i < countof(NAMES); i++) {
        restore_environment(NAMES[i], saved[i], was_set[i]);
    }
}

// send_presigned sends request to a real store by its presigned URL alone, and returns the status, or 0 without one.
static int send_presigned(Test *test, const S3Location *location, const S3Request *request, String body, String *answer)
{
    Err err = { 0 };
    String url = { 0 };
    int64_t now = clock_wall_ns() / NS_PER_SECOND;
    test_check(test, s3_presign(test->arena, location, request, now, 60, &url, &err) == ERR_OK, err.msg);
    HttpClientConfig config = { .allow_plain_http = str_starts_with(location->endpoint, S("http://")) };
    HttpClient *client = nullptr;
    test_check(test, http_client_create(&config, &client, &err) == ERR_OK, err.msg);
    if (client == nullptr) {
        return 0;
    }
    HttpRequest http = {
        .method = request->method,
        .url = url,
        .headers = request->headers,
        .header_count = request->header_count,
        .body = body,
    };
    HttpResponse response = { 0 };
    test_check(test, http_send(client, test->arena, &http, &response, &err) == ERR_OK, err.msg);
    http_client_destroy(client);
    *answer = response.body;
    return response.status;
}

// s3_reaches_a_live_store runs only with LIBMC_S3_ENDPOINT and LIBMC_S3_BUCKET set, against a store that
// exists; LIBMC_S3_REGION and LIBMC_S3_PATH_STYLE=1 set the rest, as MinIO wants.
static void s3_reaches_a_live_store(Test *test)
{
    String endpoint = { 0 };
    String bucket = { 0 };
    if (!env_get(test->arena, S("LIBMC_S3_ENDPOINT"), &endpoint) || !env_get(test->arena, S("LIBMC_S3_BUCKET"), &bucket)) {
        return;
    }
    String region = { 0 };
    String path_style = { 0 };
    Err err = { 0 };
    S3Config config = {
        .endpoint = endpoint,
        .region = env_get(test->arena, S("LIBMC_S3_REGION"), &region) ? region : S(""),
        .bucket = bucket,
        .path_style = env_get(test->arena, S("LIBMC_S3_PATH_STYLE"), &path_style) && str_equal(path_style, S("1")),
        .part_size = 5 << 20,
    };
    test_check(test, s3_credentials_from_environment(test->arena, &config.credentials, &err) == ERR_OK, err.msg);
    S3Client *client = nullptr;
    test_check(test, s3_client_create(&config, &client, &err) == ERR_OK, err.msg);
    if (client == nullptr) {
        return;
    }
    test_check(test, s3_create_bucket(client, nullptr, test->arena, &err) == ERR_OK, err.msg);
    String prefix = str_format(test->arena, "libmc-test-%lld/", (long long)(clock_wall_ns() / NS_PER_MILLISECOND));
    String key = str_concat(test->arena, prefix, S("a æøå ÆØÅ+&=.txt"));
    const HttpHeader metadata[] = { { S("sha256"), S("live") } };
    S3PutOptions options = { .metadata = { metadata, countof(metadata) } };
    String etag = { 0 };
    test_check(test, s3_put(client, nullptr, test->arena, key, S("live"), &options, &etag, &err) == ERR_OK, err.msg);

    S3Location location = {
        .endpoint = endpoint,
        .region = config.region.len > 0 ? config.region : S("us-east-1"),
        .bucket = bucket,
        .path_style = config.path_style,
        .credentials = config.credentials,
    };
    String answer = { 0 };
    S3Request get = { .method = S("GET"), .key = key };
    test_check(test, send_presigned(test, &location, &get, S(""), &answer) == 200 && str_equal(answer, S("live")),
               "a presigned GET");
    const HttpHeader if_free[] = { { S("If-None-Match"), S("*") } };
    S3Request put = { .method = S("PUT"), .key = key, .headers = if_free, .header_count = countof(if_free) };
    S3Failure failure = { 0 };
    test_check(test, send_presigned(test, &location, &put, S("new"), &answer) == 412 &&
                         s3_read_failure(test->arena, answer, &failure) &&
                         str_equal(failure.code, S("PreconditionFailed")),
               "a presigned PUT that refuses to overwrite");
    S3ListOptions folder = { .prefix = str_format(test->arena, "%.*s", (int)prefix.len - 1, prefix.data), .delimiter = S("/") };
    S3Request list = s3_list_request(test->arena, &folder);
    S3ListPage page = { 0 };
    test_check(test, send_presigned(test, &location, &list, S(""), &answer) == 200 &&
                         s3_read_list(test->arena, answer, &page, &err) == ERR_OK && page.objects.count == 0 &&
                         page.prefixes.count == 1 && str_equal(page.prefixes.items[0], prefix),
               "a presigned listing shows the folder");
    S3Location every_bucket = location;
    every_bucket.bucket = S("");
    S3Request get_buckets = { .method = S("GET") };
    S3BucketList buckets = { 0 };
    test_check(test, send_presigned(test, &every_bucket, &get_buckets, S(""), &answer) == 200 &&
                         s3_read_buckets(test->arena, answer, &buckets, &err) == ERR_OK && buckets.count > 0,
               "the buckets");

    String dir = { 0 };
    test_check(test, dir_create_temp(test->arena, S("mc-s3-live-"), &dir, &err) == ERR_OK, err.msg);
    String big_path = path_join(test->arena, dir, S("big"));
    String big = str_repeat(test->arena, S("0123456789abcdef"), (11 << 20) / 16);
    test_check(test, file_write_all(big_path, big, 0600, &err) == ERR_OK, err.msg);
    int fd = -1;
    test_check(test, file_open_append(big_path, &fd, &err) == ERR_OK, err.msg);
    String big_key = str_concat(test->arena, prefix, S("big"));
    test_check(test, s3_put_file(client, nullptr, test->arena, big_key, fd, (int64_t)big.len, nullptr, &etag, &err) == ERR_OK,
               err.msg);
    S3Object object = { 0 };
    test_check(test, s3_get_file(client, nullptr, test->arena, big_key, fd, &object, &err) == ERR_OK, err.msg);
    String back = { 0 };
    test_check(test, file_read_all(test->arena, big_path, &back, &err) == ERR_OK && str_equal(back, big),
               "a multipart upload comes back whole");
    test_check(test, s3_head(client, nullptr, test->arena, big_key, &object, &err) == ERR_OK &&
                         object.size == (int64_t)big.len,
               "HEAD of an object larger than max_response_bytes");
    file_close(fd);

    S3ObjectList objects = { 0 };
    test_check(test, s3_list(client, nullptr, test->arena, prefix, &objects, &err) == ERR_OK && objects.count == 2,
               "lists both");
    test_check(test, s3_head(client, nullptr, test->arena, key, &object, &err) == ERR_OK, err.msg);
    String value = { 0 };
    test_check(test, s3_metadata_get(&object, S("sha256"), &value) && str_equal(value, S("live")), "keeps metadata");
    test_check(test, s3_delete(client, nullptr, test->arena, key, &err) == ERR_OK, err.msg);
    test_check(test, s3_delete(client, nullptr, test->arena, big_key, &err) == ERR_OK, err.msg);
    test_check(test, s3_head(client, nullptr, test->arena, key, &object, &err) == ERR_NOT_FOUND, "gone");
    (void)dir_remove_all(dir, nullptr);
    s3_client_destroy(client);
}

// The examples of the S3 documentation, "Signature Calculations for the
// Authorization Header" and "Authenticating Requests: Using Query Parameters".
static const char EXAMPLE_SECRET[] = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

enum { MAY_24_2013 = 1369353600 };

static SigV4Problem verify_example(Arena *arena, const SigV4Received *request, String secret, int64_t now,
                                   SigV4Verified *verified)
{
    SigV4Signature signature;
    SigV4Problem problem = sigv4_read(arena, request, &signature);
    return problem != SIGV4_OK ? problem : sigv4_verify(arena, request, &signature, secret, now, verified);
}

static S3Location example_location(void)
{
    return (S3Location){
        .endpoint = S("https://s3.amazonaws.com"),
        .region = S("us-east-1"),
        .bucket = S("examplebucket"),
        .credentials = { .access_key = S("AKIAIOSFODNN7EXAMPLE"), .secret_key = S(EXAMPLE_SECRET) },
    };
}

static void s3_presign_matches_the_aws_example(Test *test)
{
    S3Location location = example_location();
    S3Request request = { .method = S("GET"), .key = S("test.txt") };
    String url = { 0 };
    Err err = { 0 };
    test_check(test, s3_presign(test->arena, &location, &request, MAY_24_2013, 86400, &url, &err) == ERR_OK, err.msg);
    test_check_str(test, url,
                   S("https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256"
                     "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
                     "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host"
                     "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"),
                   "the example in AWS's documentation of presigned URLs");
}

// received_from reads url as the server named by origin would receive it, with that Host and the request's headers.
static SigV4Received received_from(Test *test, String url, String origin, String host, const S3Request *request)
{
    test_check(test, str_starts_with(url, origin), "the URL goes to the endpoint");
    HttpHeader *headers = arena_push(test->arena, arena_size_mul(request->header_count + 1, sizeof *headers));
    size_t count = 0;
    headers[count++] = (HttpHeader){ S("Host"), host };
    for (size_t i = 0; i < request->header_count; i++) {
        headers[count++] = request->headers[i];
    }
    SigV4Received received = { .method = request->method, .headers = headers, .header_count = count };
    str_cut(str_slice(url, origin.len, url.len), '?', &received.path, &received.query);
    return received;
}

static void s3_presign_signs_what_the_server_receives(Test *test)
{
    Arena *a = test->arena;
    S3Location location = example_location();
    location.endpoint = S("https://nas.local:9000/");
    location.path_style = true;
    location.credentials.session_token = S("token/with+signs==");
    const HttpHeader headers[] = { { S("Content-Type"), S("text/plain") }, { S("If-None-Match"), S("*") } };
    S3Request put = { .method = S("PUT"), .key = S("dir/a file+æøå.txt"), .headers = headers, .header_count = countof(headers) };
    String url = { 0 };
    Err err = { 0 };
    test_check(test, s3_presign(a, &location, &put, MAY_24_2013, 900, &url, &err) == ERR_OK, err.msg);
    SigV4Received received = received_from(test, url, S("https://nas.local:9000"), S("nas.local:9000"), &put);
    test_check_str(test, received.path, S("/examplebucket/dir/a%20file%2B%C3%A6%C3%B8%C3%A5.txt"),
                   "the bucket in the path and the key encoded");
    test_check(test, str_contains(received.query, S("X-Amz-Security-Token=token%2Fwith%2Bsigns%3D%3D")),
               "the session token in the query");
    test_check(test, str_contains(received.query, S("X-Amz-SignedHeaders=content-type%3Bhost%3Bif-none-match")),
               "every header given is signed");
    SigV4Verified verified;
    test_check(test, verify_example(a, &received, S(EXAMPLE_SECRET), MAY_24_2013 + 900, &verified) == SIGV4_OK,
               "a port, an encoded key, a token and signed headers");
    test_check(test, verify_example(a, &received, S(EXAMPLE_SECRET), MAY_24_2013 + 901, &verified) == SIGV4_EXPIRED,
               "a second too late");
    received.header_count--;
    test_check(test, verify_example(a, &received, S(EXAMPLE_SECRET), MAY_24_2013, &verified) != SIGV4_OK,
               "If-None-Match left out");

    const HttpHeader query[] = { { S("prefix"), S("a b/") }, { S("list-type"), S("2") }, { S("delimiter"), S("/") } };
    S3Request list = { .method = S("GET"), .query = query, .query_count = countof(query) };
    test_check(test, s3_presign(a, &location, &list, MAY_24_2013, 900, &url, &err) == ERR_OK, err.msg);
    received = received_from(test, url, S("https://nas.local:9000"), S("nas.local:9000"), &list);
    test_check_str(test, received.path, S("/examplebucket"), "the bucket itself");
    test_check(test, str_ends_with(str_slice(received.query, 0, received.query.len - strlen("&X-Amz-Signature=") - 64),
                                   S("&delimiter=%2F&list-type=2&prefix=a%20b%2F")),
               "the parameters encoded and sorted with the signature's");
    test_check(test, verify_example(a, &received, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_OK, "a listing");

    location.bucket = S("");
    location.path_style = false;
    S3Request buckets = { .method = S("GET") };
    test_check(test, s3_presign(a, &location, &buckets, MAY_24_2013, 900, &url, &err) == ERR_OK, err.msg);
    received = received_from(test, url, S("https://nas.local:9000"), S("nas.local:9000"), &buckets);
    test_check(test, str_equal(received.path, S("/")) &&
                         verify_example(a, &received, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_OK,
               "the endpoint itself, to list the buckets");
}

static void s3_presign_refuses_what_cannot_work(Test *test)
{
    S3Location valid = example_location();
    S3Location ftp = valid;
    ftp.endpoint = S("ftp://host");
    S3Location no_endpoint = valid;
    no_endpoint.endpoint = S("");
    S3Location no_secret = valid;
    no_secret.credentials.secret_key = S("");
    S3Location no_region = valid;
    no_region.region = S("");
    S3Location no_bucket = valid;
    no_bucket.bucket = S("");
    const struct {
        const S3Location *location;
        int64_t expires_seconds;
        const char *what;
    } REFUSED[] = {
        { &ftp, 60, "an endpoint that is not HTTP" }, { &no_endpoint, 60, "no endpoint" },
        { &no_secret, 60, "no secret key" },          { &no_region, 60, "no region" },
        { &no_bucket, 60, "a key without a bucket" }, { &valid, 0, "no time at all" },
        { &valid, 604801, "more than seven days" },
    };
    S3Request request = { .method = S("GET"), .key = S("k") };
    String url = { 0 };
    for (size_t i = 0; i < countof(REFUSED); i++) {
        test_check(test, s3_presign(test->arena, REFUSED[i].location, &request, MAY_24_2013, REFUSED[i].expires_seconds,
                                    &url, nullptr) == ERR_INVALID_ARGUMENT,
                   REFUSED[i].what);
    }
    test_check(test, s3_presign(test->arena, &valid, &request, MAY_24_2013, 604800, &url, nullptr) == ERR_OK,
               "seven days");
}

static void s3_read_list_reads_a_folder(Test *test)
{
    Arena *a = test->arena;
    S3ListPage page = { 0 };
    Err err = { 0 };
    String body = S("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n"
                    "  <Name>bucket</Name><Prefix>a/</Prefix><KeyCount>3</KeyCount><Delimiter>/</Delimiter>\n"
                    "  <IsTruncated>true</IsTruncated><NextContinuationToken>1ueG+/=</NextContinuationToken>\n"
                    "  <Contents><Key>a/x &amp; &lt;æ&gt;.txt</Key><LastModified>2024-03-13T10:00:00.250Z</LastModified>"
                    "<ETag>&quot;abc-2&quot;</ETag><Size>6442450944</Size><Owner><ID>me</ID></Owner></Contents>\n"
                    "  <Contents><Key>a/</Key><LastModified>2024-03-13T10:00:00Z</LastModified><Size>0</Size></Contents>\n"
                    "  <CommonPrefixes><Prefix>a/b/</Prefix></CommonPrefixes>\n"
                    "  <CommonPrefixes><Prefix>a/ø/</Prefix></CommonPrefixes>\n"
                    "</ListBucketResult>");
    test_check(test, s3_read_list(a, body, &page, &err) == ERR_OK, err.msg);
    test_check(test, page.objects.count == 2 && page.prefixes.count == 2, "two objects and two folders");
    if (page.objects.count == 2 && page.prefixes.count == 2) {
        S3Object first = page.objects.items[0];
        test_check_str(test, first.key, S("a/x & <æ>.txt"), "an escaped key");
        test_check_str(test, first.etag, S("abc-2"), "the ETag without quotes");
        test_check(test, first.size == 6442450944, "a size over 4 GiB");
        test_check(test, first.last_modified_ns == 1710324000LL * NS_PER_SECOND + 250000000, "LastModified");
        test_check_str(test, page.objects.items[1].key, S("a/"), "a folder marker");
        test_check_str(test, page.prefixes.items[1], S("a/ø/"), "a folder");
    }
    test_check_str(test, page.next_token, S("1ueG+/="), "the token of the next page");

    test_check(test, s3_read_list(a, S("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"), &page,
                                  &err) == ERR_OK &&
                         page.objects.count == 0 && page.prefixes.count == 0 && page.next_token.len == 0,
               "an empty last page");
}

static void s3_read_list_refuses_other_answers(Test *test)
{
    static const char *const OTHERS[] = {
        "",
        "<html><body>Sign in to the Wi-Fi</body></html>",
        "<Error><Code>AccessDenied</Code></Error>",
        "<ListBucketResult><Contents><Key>cut sho",
        "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
    };
    for (size_t i = 0; i < countof(OTHERS); i++) {
        S3ListPage page = { 0 };
        test_check(test, s3_read_list(test->arena, S(OTHERS[i]), &page, nullptr) == ERR_PARSE, OTHERS[i]);
    }
}

static void s3_read_buckets_reads_names_and_dates(Test *test)
{
    S3BucketList buckets = { 0 };
    Err err = { 0 };
    String body = S("<ListAllMyBucketsResult><Owner><ID>1</ID><DisplayName>me</DisplayName></Owner><Buckets>"
                    "<Bucket><Name>one</Name><CreationDate>2024-03-13T10:00:00.000Z</CreationDate></Bucket>"
                    "<Bucket><Name>two</Name><CreationDate></CreationDate></Bucket>"
                    "</Buckets></ListAllMyBucketsResult>");
    test_check(test, s3_read_buckets(test->arena, body, &buckets, &err) == ERR_OK, err.msg);
    test_check(test, buckets.count == 2 && str_equal(buckets.items[0].name, S("one")) &&
                         buckets.items[0].created_ns == 1710324000LL * NS_PER_SECOND &&
                         str_equal(buckets.items[1].name, S("two")) && buckets.items[1].created_ns == 0,
               "both buckets, one without a date");
    test_check(test, s3_read_buckets(test->arena, S("<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>"),
                                     &buckets, &err) == ERR_OK &&
                         buckets.count == 0,
               "no buckets");
    test_check(test, s3_read_buckets(test->arena, S("<ListBucketResult/>"), &buckets, &err) == ERR_PARSE, "a listing");
}

static void s3_read_failure_finds_the_code(Test *test)
{
    S3Failure failure = { 0 };
    test_check(test, s3_read_failure(test->arena, S("<Error><Code>NoSuchKey</Code><Message>Gone</Message></Error>"),
                                     &failure) &&
                         str_equal(failure.code, S("NoSuchKey")) && str_equal(failure.message, S("Gone")),
               "S3's code and message");
    test_check(test, !s3_read_failure(test->arena, S(""), &failure), "the empty answer to a HEAD");
    test_check(test, !s3_read_failure(test->arena, S("<html>502 Bad Gateway"), &failure), "a proxy's page");
}

static void sigv4_verify_checks_the_aws_examples(Test *test)
{
    Arena *a = test->arena;
    HttpHeader get_headers[] = {
        { S("Host"), S("examplebucket.s3.amazonaws.com") },
        { S("Range"), S("bytes=0-9") },
        { S("x-amz-content-sha256"), S("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") },
        { S("x-amz-date"), S("20130524T000000Z") },
        { S("Authorization"),
          S("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,"
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") },
    };
    SigV4Received get = { S("GET"), S("/test.txt"), S(""), get_headers, countof(get_headers) };
    SigV4Signature signature;
    test_check(test, sigv4_read(a, &get, &signature) == SIGV4_OK && str_equal(signature.access_key, S("AKIAIOSFODNN7EXAMPLE")) &&
                         str_equal(signature.region, S("us-east-1")) && str_equal(signature.service, S("s3")),
               "the claimed key, region and service");
    SigV4Verified verified;
    test_check(test, verify_example(a, &get, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_OK &&
                         verified.payload == SIGV4_PAYLOAD_SHA256,
               "the GET example, its payload hash left to check");
    test_check(test, verify_example(a, &get, S("not the secret"), MAY_24_2013, &verified) == SIGV4_MISMATCH,
               "another secret");
    test_check(test, verify_example(a, &get, S(EXAMPLE_SECRET), MAY_24_2013 + 16 * 60, &verified) == SIGV4_SKEWED,
               "16 minutes late");
    get_headers[1].value = S("bytes=0-10");
    test_check(test, verify_example(a, &get, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_MISMATCH,
               "a signed header changed");
    get.header_count = 3;
    test_check(test, verify_example(a, &get, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_MISSING,
               "no signature");

    const HttpHeader host[] = { { S("host"), S("examplebucket.s3.amazonaws.com") } };
    SigV4Received presigned = {
        S("GET"), S("/test.txt"),
        S("X-Amz-Algorithm=AWS4-HMAC-SHA256"
          "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"
          "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host"
          "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"),
        host, countof(host),
    };
    test_check(test, verify_example(a, &presigned, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_OK &&
                         verified.payload == SIGV4_PAYLOAD_UNSIGNED,
               "the presigned example");
    test_check(test, verify_example(a, &presigned, S(EXAMPLE_SECRET), MAY_24_2013 + 86401, &verified) == SIGV4_EXPIRED,
               "a day and a second later");

    const HttpHeader put_headers[] = {
        { S("Host"), S("s3.amazonaws.com") },
        { S("x-amz-date"), S("20130524T000000Z") },
        { S("x-amz-storage-class"), S("REDUCED_REDUNDANCY") },
        { S("x-amz-content-sha256"), S("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") },
        { S("Content-Encoding"), S("aws-chunked") },
        { S("x-amz-decoded-content-length"), S("66560") },
        { S("Content-Length"), S("66824") },
        { S("Authorization"),
          S("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            "SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;"
            "x-amz-decoded-content-length;x-amz-storage-class,"
            "Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9") },
    };
    SigV4Received put = { S("PUT"), S("/examplebucket/chunkObject.txt"), S(""), put_headers, countof(put_headers) };
    test_check(test, verify_example(a, &put, S(EXAMPLE_SECRET), MAY_24_2013, &verified) == SIGV4_OK &&
                         verified.payload == SIGV4_PAYLOAD_STREAMING_SIGNED,
               "the streaming example's seed signature");
    String first = sigv4_chunk_signature(a, &verified, verified.seed_signature, sha256_hex(a, str_repeat(a, S("a"), 65536)));
    test_check_str(test, first, S("ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"), "its first chunk");
    String second = sigv4_chunk_signature(a, &verified, first, sha256_hex(a, str_repeat(a, S("a"), 1024)));
    test_check_str(test, second, S("0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"), "its second");
    String last = sigv4_chunk_signature(a, &verified, second, sha256_hex(a, S("")));
    test_check_str(test, last, S("b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"), "its last");
}

// Sent is a body as the client sent it, read back a few bytes at a time.
typedef struct Sent {
    String data;
    size_t at;
} Sent;

[[nodiscard]] static Error read_sent(void *context, char *buffer, size_t capacity, size_t *got, Err *err)
{
    Sent *sent = context;
    *got = min_size(min_size(capacity, 1000), sent->data.len - sent->at);
    memcpy(buffer, sent->data.data + sent->at, *got);
    sent->at += *got;
    return ERR_OK;
}

// decode reads all of data through a SigV4Body, or as much as it passes.
[[nodiscard]] static Error decode(Arena *arena, const SigV4Verified *verified, String data, SigV4Body *body, String *decoded)
{
    Sent sent = { data, 0 };
    sigv4_body_init(body, arena, verified, read_sent, &sent);
    StringBuilder out = str_builder_create(arena, data.len);
    char buffer[3000];
    size_t got = 0;
    Error e;
    while ((e = sigv4_body_read(body, buffer, sizeof buffer, &got, nullptr)) == ERR_OK && got > 0) {
        str_builder_append(&out, (String){ buffer, got });
    }
    *decoded = str_builder_finish(&out);
    return e;
}

// streaming_example is the verified PUT of S3's aws-chunked example.
static SigV4Verified streaming_example(Arena *arena)
{
    const HttpHeader headers[] = {
        { S("Host"), S("s3.amazonaws.com") },
        { S("x-amz-date"), S("20130524T000000Z") },
        { S("x-amz-storage-class"), S("REDUCED_REDUNDANCY") },
        { S("x-amz-content-sha256"), S("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") },
        { S("Content-Encoding"), S("aws-chunked") },
        { S("x-amz-decoded-content-length"), S("66560") },
        { S("Content-Length"), S("66824") },
        { S("Authorization"),
          S("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            "SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;"
            "x-amz-decoded-content-length;x-amz-storage-class,"
            "Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9") },
    };
    SigV4Received put = { S("PUT"), S("/examplebucket/chunkObject.txt"), S(""), headers, countof(headers) };
    SigV4Verified verified = { 0 };
    unused(verify_example(arena, &put, S(EXAMPLE_SECRET), MAY_24_2013, &verified));
    return verified;
}

static void sigv4_body_decodes_aws_chunked(Test *test)
{
    Arena *a = test->arena;
    SigV4Verified verified = streaming_example(a);
    String sixty_four_kib = str_repeat(a, S("a"), 65536);
    String one_kib = str_repeat(a, S("a"), 1024);
    String example = str_format(a,
                                "10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n"
                                "%s\r\n"
                                "400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n"
                                "%s\r\n"
                                "0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n",
                                sixty_four_kib.data, one_kib.data);
    test_check(test, example.len == 66824, "the example's Content-Length");
    SigV4Body body;
    String decoded;
    test_check(test, decode(a, &verified, example, &body, &decoded) == ERR_OK &&
                         str_equal(decoded, str_concat(a, sixty_four_kib, one_kib)),
               "S3's example, read in pieces across its chunks");
    char *forged = arena_push(a, example.len);
    memcpy(forged, example.data, example.len);
    forged[70000 - 4000] = 'b';
    test_check(test, decode(a, &verified, (String){ forged, example.len }, &body, &decoded) == ERR_PARSE &&
                         body.problem == SIGV4_BODY_SIGNATURE_MISMATCH,
               "a byte changed in a signed chunk");
    test_check(test, decode(a, &verified, str_slice(example, 0, 66000), &body, &decoded) == ERR_PARSE &&
                         body.problem == SIGV4_BODY_MALFORMED,
               "a body cut short");

    SigV4Verified unsigned_trailer = verified;
    unsigned_trailer.payload = SIGV4_PAYLOAD_STREAMING_UNSIGNED_TRAILER;
    String checksum = S("");
    test_check(test, decode(a, &unsigned_trailer, S("5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n"), &body,
                            &decoded) == ERR_OK &&
                         str_equal(decoded, S("hello")) &&
                         sigv4_body_trailer(&body, S("X-Amz-Checksum-Crc32"), &checksum) &&
                         str_equal(checksum, S("NhCmhg==")),
               "unsigned chunks and their trailer");
    test_check(test, decode(a, &unsigned_trailer, S("zz\r\nhello\r\n0\r\n\r\n"), &body, &decoded) == ERR_PARSE &&
                         body.problem == SIGV4_BODY_MALFORMED,
               "a chunk size that is not hex");
}

static void sigv4_body_checks_a_signed_trailer(Test *test)
{
    Arena *a = test->arena;
    SigV4Verified verified = streaming_example(a);
    verified.payload = SIGV4_PAYLOAD_STREAMING_SIGNED_TRAILER;
    String first = sigv4_chunk_signature(a, &verified, verified.seed_signature, sha256_hex(a, S("hello")));
    String last = sigv4_chunk_signature(a, &verified, first, sha256_hex(a, S("")));
    String to_sign = str_format(a, "AWS4-HMAC-SHA256-TRAILER\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n%s\n%s",
                                last.data, sha256_hex(a, S("x-amz-checksum-crc32:NhCmhg==\n")).data);
    uint8_t digest[SHA256_LEN];
    hmac_sha256(verified.signing_key, to_sign, digest);
    String trailer_signature = hex_encode(a, digest, SHA256_LEN);
    const char *format = "5;chunk-signature=%s\r\nhello\r\n0;chunk-signature=%s\r\n"
                         "x-amz-checksum-crc32:NhCmhg==\r\nx-amz-trailer-signature:%s\r\n\r\n";
    SigV4Body body;
    String decoded;
    test_check(test, decode(a, &verified, str_format(a, format, first.data, last.data, trailer_signature.data), &body,
                            &decoded) == ERR_OK && str_equal(decoded, S("hello")),
               "a trailer signed after the last chunk");
    test_check(test, decode(a, &verified, str_format(a, format, first.data, last.data, first.data), &body, &decoded) ==
                             ERR_PARSE && body.problem == SIGV4_BODY_SIGNATURE_MISMATCH,
               "a trailer with another signature");
}

static void sigv4_body_checks_the_whole_body_hash(Test *test)
{
    Arena *a = test->arena;
    SigV4Verified verified = { .payload = SIGV4_PAYLOAD_SHA256, .payload_hash = sha256_hex(a, S("blåbær")) };
    SigV4Body body;
    String decoded;
    test_check(test, decode(a, &verified, S("blåbær"), &body, &decoded) == ERR_OK && str_equal(decoded, S("blåbær")),
               "the body it was signed with");
    test_check(test, decode(a, &verified, S("bringebær"), &body, &decoded) == ERR_PARSE &&
                         body.problem == SIGV4_BODY_HASH_MISMATCH,
               "another body");
}

const TestCase S3_TESTS[] = {
    { "s3_stores_reads_and_removes_objects", s3_stores_reads_and_removes_objects },
    { "s3_moves_files_in_parts", s3_moves_files_in_parts },
    { "s3_lists_every_page", s3_lists_every_page },
    { "s3_tries_again_and_stops", s3_tries_again_and_stops },
    { "s3_finds_credentials_like_the_aws_tools", s3_finds_credentials_like_the_aws_tools },
    { "s3_reaches_a_live_store", s3_reaches_a_live_store },
    { "s3_presign_matches_the_aws_example", s3_presign_matches_the_aws_example },
    { "s3_presign_signs_what_the_server_receives", s3_presign_signs_what_the_server_receives },
    { "s3_presign_refuses_what_cannot_work", s3_presign_refuses_what_cannot_work },
    { "s3_read_list_reads_a_folder", s3_read_list_reads_a_folder },
    { "s3_read_list_refuses_other_answers", s3_read_list_refuses_other_answers },
    { "s3_read_buckets_reads_names_and_dates", s3_read_buckets_reads_names_and_dates },
    { "s3_read_failure_finds_the_code", s3_read_failure_finds_the_code },
    { "sigv4_verify_checks_the_aws_examples", sigv4_verify_checks_the_aws_examples },
    { "sigv4_body_decodes_aws_chunked", sigv4_body_decodes_aws_chunked },
    { "sigv4_body_checks_a_signed_trailer", sigv4_body_checks_a_signed_trailer },
    { "sigv4_body_checks_the_whole_body_hash", sigv4_body_checks_the_whole_body_hash },
    { nullptr, nullptr },
};
