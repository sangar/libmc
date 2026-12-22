#include "s3_url.h"

#include "mc/container/sort.h"

static String in_bucket_domain(Arena *arena, String bucket, String host)
{
    return str_format(arena, "%.*s.%.*s", (int)bucket.len, bucket.data, (int)host.len, host.data);
}

Error s3_address(Arena *arena, String endpoint, String bucket, bool path_style, S3Address *address, Err *err)
{
    int n = (int)endpoint.len;
    size_t separator = 0;
    if (!str_find(endpoint, S("://"), &separator)) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: endpoint %.*s: want scheme://host[:port]", n, endpoint.data);
    }
    String scheme = str_slice(endpoint, 0, separator);
    bool https = str_equal(scheme, S("https"));
    String host = { 0 };
    String path = { 0 };
    str_cut(str_slice(endpoint, separator + 3, endpoint.len), '/', &host, &path);
    if (!https && !str_equal(scheme, S("http"))) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: endpoint %.*s: want http:// or https://", n, endpoint.data);
    }
    if ((https && str_ends_with(host, S(":443"))) || (!https && str_ends_with(host, S(":80")))) {
        host = str_slice(host, 0, host.len - (https ? 4 : 3));
    }
    // The host name ends at the port's colon, or after the bracket of an IPv6 address.
    String name = host;
    size_t colon = 0;
    size_t bracket = 0;
    if (str_starts_with(host, S("["))) {
        name = str_find_char(host, ']', &bracket) ? str_slice(host, 0, bracket + 1) : host;
    } else if (str_find_last_char(host, ':', &colon)) {
        name = str_slice(host, 0, colon);
    }
    if (name.len == 0) {
        return err_set(err, ERR_INVALID_ARGUMENT, "s3: endpoint %.*s has no host", n, endpoint.data);
    }
    bool in_host = !path_style && bucket.len > 0;
    *address = (S3Address){
        .scheme = str_copy(arena, scheme),
        .host = in_host ? in_bucket_domain(arena, bucket, host) : str_copy(arena, host),
        .host_name = in_host ? in_bucket_domain(arena, bucket, name) : str_copy(arena, name),
    };
    return ERR_OK;
}

String s3_canonical_path(Arena *arena, String bucket, bool path_style, String key)
{
    StringBuilder path = str_builder_create(arena, 128);
    str_builder_append_char(&path, '/');
    if (path_style) {
        str_builder_append(&path, bucket);
        if (key.len > 0) {
            str_builder_append_char(&path, '/');
        }
    }
    str_builder_append(&path, str_percent_encode(arena, key, true));
    return str_builder_finish(&path);
}

static int compare_parameters(const void *context, const void *a, const void *b)
{
    const HttpHeader *x = a;
    const HttpHeader *y = b;
    int order = str_compare(x->name, y->name);
    return order != 0 ? order : str_compare(x->value, y->value);
}

String s3_canonical_query(Arena *arena, const HttpHeader *parameters, size_t count)
{
    HttpHeader *sorted = arena_push(arena, arena_size_mul(count + 1, sizeof *sorted));
    for (size_t i = 0; i < count; i++) {
        sorted[i] = (HttpHeader){ str_percent_encode(arena, parameters[i].name, false),
                                  str_percent_encode(arena, parameters[i].value, false) };
    }
    sort_stable(arena, sorted, count, sizeof *sorted, compare_parameters, nullptr);
    StringBuilder query = str_builder_create(arena, 128);
    for (size_t i = 0; i < count; i++) {
        str_builder_append_format(&query, "%s%.*s=%.*s", i > 0 ? "&" : "", (int)sorted[i].name.len,
                                  sorted[i].name.data, (int)sorted[i].value.len, sorted[i].value.data);
    }
    return str_builder_finish(&query);
}
