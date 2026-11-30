#pragma once

#include <stddef.h>
#include <stdint.h>

#include "mc/core/arena.h"
#include "mc/core/error.h"
#include "mc/encoding/mail.h"
#include "mc/net/dkim.h"
#include "mc/net/dmarc.h"
#include "mc/net/dns.h"
#include "mc/net/spf.h"
#include "mc/net/tls.h"
#include "mc/text/str.h"

// An inbound SMTP server, an MX: RFC 5321 read strictly, with PIPELINING,
// 8BITMIME, SMTPUTF8, ENHANCEDSTATUSCODES, SIZE and STARTTLS. Any bare CR or
// LF ends the session with 521, so "\n.\n" never ends a message (SMTP
// smuggling, CVE-2023-51764), and plaintext pipelined after STARTTLS is
// dropped (CVE-2011-0411). smtpbed attacks it, against Postfix.

// SmtpServerLimits bound what a client can make the server hold. Zero takes
// the field from smtp_server_defaults.
typedef struct SmtpServerLimits {
    size_t max_line_bytes; // a command or text line without its CRLF; RFC 5321 4.5.3.1.6 allows 998
    size_t max_message_bytes;
    size_t max_recipients;
    size_t max_connections;
    unsigned timeout_seconds; // a connection silent this long is closed; at most INT_MAX / 1000
} SmtpServerLimits;

// SmtpMessage is one message for the application, as the client sent it
// after DATA. Its views live until the handler returns.
typedef struct SmtpMessage {
    String sender;         // MAIL FROM's path, empty for a bounce
    StringList recipients; // the RCPT TO paths accepted, in order
    // raw is the content with the dots RFC 5321 4.5.2 stuffs removed, each
    // line ending in CRLF, under the fields the server puts on top:
    // Authentication-Results when it checks the sender, then Received. The
    // content's own Authentication-Results fields that claim to come from
    // the server's hostname are removed, as RFC 8601 5 asks.
    String raw;
    ParsedMail mail; // raw as mail_parse reads it
    // spf, dkim and dmarc are what the server found when it checked the
    // sender: SPF_NONE, no signatures and DMARC_NONE when it checks nothing.
    SpfResult spf;
    DkimSignatures dkim;
    Dmarc dmarc;
} SmtpMessage;

// SmtpMessageHandler takes message for delivery. The client gets 250 only
// once it returns ERR_OK, as RFC 5321 6.1 makes the server responsible for
// the message from then on; any error is answered 451 so the client tries
// again later. Handlers run on the connections' threads, several at once, so
// context must be safe to share.
typedef Error (*SmtpMessageHandler)(void *context, const SmtpMessage *message, Err *err);

typedef struct SmtpServerConfig {
    String address; // host:port as net_listen takes it; port 0 picks a free one
    // hostname names the server in its greeting, its EHLO reply and the
    // Received field, and is the authserv-id of Authentication-Results. It
    // is an ASCII domain; empty is localhost.
    String hostname;
    SmtpServerLimits limits;
    // tls, when set, is offered by STARTTLS; the server borrows it until
    // smtp_server_destroy.
    TlsServer *tls;
    // dns, when set, checks the sender of each message with SPF, DKIM and
    // DMARC and puts the results in an Authentication-Results field on top,
    // RFC 8601. A message that fails DMARC where its From domain asks for
    // p=reject is refused with 550 and not handed over. The server borrows
    // dns until smtp_server_destroy.
    DnsResolver *dns;
    SmtpMessageHandler handler; // nullptr accepts every message and drops it
    void *context;
} SmtpServerConfig;

typedef struct SmtpServer SmtpServer;

// smtp_server_defaults are the limits smtpbed tests the server under: lines
// of the 998 bytes RFC 5321 allows, messages of 1 MiB, 100 recipients, 64
// connections and 5 seconds of silence. A message is held whole in memory,
// copied once for each of up to 8 DKIM signatures while it is checked, so
// clients can make the server hold about a dozen times max_message_bytes
// times max_connections. There is no limit per client yet, so one client can
// take every connection. A production MX wants a longer timeout: RFC 5321
// 4.5.3.2.7 gives servers 5 minutes.
SmtpServerLimits smtp_server_defaults(void);

// smtp_server_create copies config, listens on config->address and receives
// mail until smtp_server_destroy, a thread per connection. Past
// max_connections, a client is answered 421 and closed. A hostname that is
// not a domain, or a timeout too long, is ERR_INVALID_ARGUMENT. The caller
// owns the server.
[[nodiscard]] Error smtp_server_create(const SmtpServerConfig *config, SmtpServer **server, Err *err);
uint16_t smtp_server_port(const SmtpServer *server);
// smtp_server_destroy stops accepting and waits for open connections to end,
// which a client that keeps talking can put off.
void smtp_server_destroy(SmtpServer *server);

// SmtpSession is one client's conversation with no socket: bytes in,
// replies out. The server runs one per connection; tests and fuzzers can run
// one directly.
typedef struct SmtpSession SmtpSession;

typedef enum SmtpSessionState {
    SMTP_SESSION_OPEN,
    SMTP_SESSION_START_TLS, // send the replies, then run the TLS handshake and go on reading through it
    SMTP_SESSION_ENDED,     // send the replies, then close
} SmtpSessionState;

// smtp_session_create starts a session in arena and appends its greeting to
// replies. It offers STARTTLS when config has tls, and keeps config, which
// must outlive it; config's address is not used, and its hostname must be
// one smtp_server_create takes. client_address, the client's IP address,
// goes into each message's Received field.
// smtp_session_destroy frees what it holds outside arena.
SmtpSession *smtp_session_create(Arena *arena, const SmtpServerConfig *config, String client_address,
                                 StringBuilder *replies);
void smtp_session_destroy(SmtpSession *session);
// smtp_session_feed reads data, which may hold any part of a conversation,
// and appends the replies. After SMTP_SESSION_START_TLS the rest of data is
// dropped.
SmtpSessionState smtp_session_feed(SmtpSession *session, String data, StringBuilder *replies);
