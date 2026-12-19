#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/net/http.h"
#include "mc/net/http_server_types.h"
#include "mc/net/tls.h"
#include "mc/text/str.h"

// An HTTP/1.1 server for web applications, over TLS when given a TlsServer,
// and HTTP/2 when the TLS handshake chooses it, with nghttp2.
// Event loops own the connections and parse requests with llhttp; a pool of
// worker threads runs the handler,
// so a handler may block, as on a database query, without holding up other
// connections. Requests are refused unless they are unambiguous: one Host,
// no Content-Length beside Transfer-Encoding, single spaces, CRLF line ends.

// http_query_param finds the first parameter called name in query, a request's
// query without its '?', and decodes its value as a form does: '+' is a
// space and %XX a byte, while a '%' that begins no escape stays as it is.
// "?uploads" has the parameter uploads with an empty value.
bool http_query_param(Arena *arena, String query, String name, String *value);

typedef enum HttpRangeResult {
    HTTP_RANGE_NONE,          // no range to honour: answer the whole body with 200
    HTTP_RANGE_SATISFIABLE,   // answer [first, last] with 206 and Content-Range
    HTTP_RANGE_UNSATISFIABLE, // answer 416
} HttpRangeResult;

// http_parse_range reads a Range field of a single bytes range, such as
// bytes=0-499, bytes=500- or bytes=-500, against a body of size bytes into
// the inclusive [*first, *last], cut to the body. Several ranges, another
// unit or a malformed field are HTTP_RANGE_NONE, which RFC 9110 14.2 lets a
// server answer with the whole body.
HttpRangeResult http_parse_range(String field, int64_t size, int64_t *first, int64_t *last);

// http_negotiate_language returns the language tag of offered, count of them
// with the default first, that the Accept-Language field accept ranks highest
// by RFC 9110 12.4.2's weights, a tie going to the range listed first. A range
// matches a tag equal to it in any ASCII case, or one of the two being the
// other's prefix up to a hyphen: "en" matches "en-GB", and "nb-NO" matches
// "nb". "*" matches the default. A range weighted 0 or malformed matches
// nothing, and with no match the default is returned.
String http_negotiate_language(String accept, const String *offered, size_t count);

// HttpHandler answers request in response, allocating only from arena, which
// lives until the response is sent. Several run at once on worker threads, so
// context must be safe to share. An error is answered with an empty 500.
typedef Error (*HttpHandler)(void *context, Arena *arena, const HttpServerRequest *request,
                             HttpServerResponse *response, Err *err);

// HttpExchange is one request whose body and response stream, for a handler
// that reads an upload as it arrives or sends a body it never holds whole.
// Its functions are for the handler's thread, until the handler returns.
typedef struct HttpExchange HttpExchange;

// HttpStreamHandler answers the request in exchange: it may read the body
// with http_exchange_read, then starts the response with http_exchange_start
// and sends its body with http_exchange_write. Returning without starting is
// answered with an empty 500, as is an error before starting, or 400 when
// the client framed the body wrongly; an error after
// it, or a body shorter than announced, ends the connection on HTTP/1.1 or
// resets the stream on HTTP/2, so the client sees the response was cut short.
typedef Error (*HttpStreamHandler)(void *context, HttpExchange *exchange, Err *err);

// http_exchange_request is the request with an empty body.
const HttpServerRequest *http_exchange_request(const HttpExchange *exchange);
// http_exchange_arena is the handler's to allocate from until it returns.
Arena *http_exchange_arena(HttpExchange *exchange);

// http_exchange_read waits for the next piece of the body, stores up to
// capacity bytes of it in buffer and their count in *got, which is 0 once the
// body has ended. The first read tells a client that sent Expect:
// 100-continue to send the body, so a handler can refuse an upload unread.
// Fails with ERR_NETWORK when the client went away and ERR_PARSE when it
// framed the body wrongly. Until it is read, the client is held back.
[[nodiscard]] Error http_exchange_read(HttpExchange *exchange, char *buffer, size_t capacity, size_t *got, Err *err);

// http_exchange_start sends the response's head: status and headers as
// HttpServerResponse takes them, with a body of content_length bytes, or of a
// length not known yet when it is negative, which goes chunked on HTTP/1.1 and
// until the connection closes on HTTP/1.0. HEAD, 204 and 304 get the head
// alone, with Content-Length still as given. A field that cannot go out fails
// with ERR_INVALID_ARGUMENT and starts nothing.
[[nodiscard]] Error http_exchange_start(HttpExchange *exchange, unsigned status, const HttpHeader *headers,
                                        size_t header_count, int64_t content_length, Err *err);
// http_exchange_write sends data as the next piece of the body, waiting
// while the client is slow to read. More than content_length fails with
// ERR_INVALID_ARGUMENT, and a client gone with ERR_NETWORK; a response
// without a body drops it.
[[nodiscard]] Error http_exchange_write(HttpExchange *exchange, String data, Err *err);

typedef struct HttpServerConfig {
    String address; // host:port as net_listen takes it; port 0 picks a free one
    HttpServerLimits limits;
    size_t loop_count;   // event loop threads: 1
    size_t worker_count; // handler threads: one per CPU
    HttpHandler handler;
    // stream_handler, when set, answers every request instead of handler.
    // Responses it sends are not compressed.
    HttpStreamHandler stream_handler;
    void *context;
    // tls, when set, serves every connection over TLS with it; the server
    // borrows it until http_server_destroy. http_server_exchange ignores it.
    TlsServer *tls;
    const HttpCompression *compression; // copied; nullptr compresses nothing
} HttpServerConfig;

typedef struct HttpServer HttpServer;

// http_server_create listens on config->address and serves until
// http_server_destroy. The caller owns the server.
[[nodiscard]] Error http_server_create(const HttpServerConfig *config, HttpServer **server, Err *err);
uint16_t http_server_port(const HttpServer *server);
// http_server_destroy stops accepting, closes idle connections, lets requests
// already started finish within the timeout, and waits for their handlers.
void http_server_destroy(HttpServer *server);

// http_server_exchange runs config's handler, not a stream_handler, on this thread, with no socket,
// for one connection on which a client sends each piece in turn and then
// closes. Pieces that begin with HTTP/2's connection preface are spoken to
// as HTTP/2 is with prior knowledge, which a server on a socket does only
// after ALPN chose it. *answer is every byte the server answered, in arena.
[[nodiscard]] Error http_server_exchange(Arena *arena, const HttpServerConfig *config, StringList pieces,
                                         String *answer, Err *err);
