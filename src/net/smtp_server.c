#include "mc/net/smtp_server.h"

#include <assert.h>
#include <limits.h>
#include <stdatomic.h>
#include <string.h>

#include "mail_header.h"
#include "mc/platform/platform.h"
#include "mc/text/utf8.h"

enum { MAX_PATH_BYTES = 256, MAX_LOCAL_PART_BYTES = 64, MAX_LABEL_BYTES = 63 }; // RFC 5321 4.5.3.1, RFC 1035 2.3.4
enum { CONTENT_CAPACITY = 4096, MAX_DOMAIN_BYTES = 255 }; // RFC 5321 4.5.3.1.2

// Stage is how far the conversation has come, RFC 5321 4.1.4's order.
typedef enum Stage {
    STAGE_CONNECTED,  // no EHLO or HELO yet
    STAGE_READY,      // greeted, no transaction
    STAGE_MAIL,       // MAIL accepted
    STAGE_RECIPIENTS, // at least one RCPT accepted
    STAGE_DATA,       // reading the message
    STAGE_ENDED,
} Stage;

struct SmtpSession {
    const SmtpServerConfig *config;
    SmtpServerLimits limits; // config's, with defaults for the fields it leaves zero
    String hostname;
    Stage stage;
    StringBuilder line; // the line being read, without its CRLF
    bool line_too_long;
    bool after_cr;
    bool smtputf8; // the transaction's MAIL carried SMTPUTF8
    String client_address;
    StringBuilder helo; // the name the client gave in EHLO or HELO
    bool extended;      // it said EHLO
    // transaction holds the sender, the recipients and the content, and is
    // reset with the transaction, so a connection holds one message at most.
    Arena *transaction;
    String sender;
    StringList recipients;
    StringBuilder content;
    String refusal; // why the message being read will be refused, empty while it is fine
    bool tls_active;
    bool tls_starting; // STARTTLS was accepted and the rest of the input is to be dropped
};

SmtpServerLimits smtp_server_defaults(void)
{
    return (SmtpServerLimits){
        .max_line_bytes = 998,
        .max_message_bytes = 1 << 20,
        .max_recipients = 100,
        .max_connections = 64,
        .timeout_seconds = 5,
    };
}

static SmtpServerLimits limits_with_defaults(SmtpServerLimits limits)
{
    SmtpServerLimits defaults = smtp_server_defaults();
    return (SmtpServerLimits){
        .max_line_bytes = limits.max_line_bytes != 0 ? limits.max_line_bytes : defaults.max_line_bytes,
        .max_message_bytes = limits.max_message_bytes != 0 ? limits.max_message_bytes : defaults.max_message_bytes,
        .max_recipients = limits.max_recipients != 0 ? limits.max_recipients : defaults.max_recipients,
        .max_connections = limits.max_connections != 0 ? limits.max_connections : defaults.max_connections,
        .timeout_seconds = limits.timeout_seconds != 0 ? limits.timeout_seconds : defaults.timeout_seconds,
    };
}

static void reply(StringBuilder *replies, String text)
{
    str_builder_append(replies, text);
    str_builder_append(replies, S("\r\n"));
}

static void end(SmtpSession *session, StringBuilder *replies, String text)
{
    reply(replies, text);
    session->stage = STAGE_ENDED;
}

static void transaction_reset(SmtpSession *session)
{
    session->stage = STAGE_READY;
    session->smtputf8 = false;
    session->sender = S("");
    session->recipients = (StringList){ 0 };
    session->content = (StringBuilder){ 0 };
    arena_reset(session->transaction);
}

static bool has_control_byte(String text)
{
    for (size_t i = 0; i < text.len; i++) {
        unsigned char byte = (unsigned char)text.data[i];
        if (byte < 0x20 || byte == 0x7f) {
            return true;
        }
    }
    return false;
}

static bool is_ascii(String text)
{
    for (size_t i = 0; i < text.len; i++) {
        if ((unsigned char)text.data[i] >= 0x80) {
            return false;
        }
    }
    return true;
}

// path_parse splits "FROM:<path> parameters" or "TO:<path> parameters", the
// keyword in any case and no space before the path, as RFC 5321 4.1.2 has it.
static bool path_parse(String argument, String keyword, String *path, String *parameters)
{
    if (argument.len < keyword.len ||
        !str_equal_ignore_case(str_slice(argument, 0, keyword.len), keyword)) { // modern-c: allow ascii-text
        return false;
    }
    String rest = str_slice(argument, keyword.len, argument.len);
    size_t close = 0;
    if (!str_starts_with(rest, S("<")) || !str_find_char(rest, '>', &close)) {
        return false;
    }
    *path = str_slice(rest, 1, close);
    *parameters = str_slice(rest, close + 1, rest.len);
    return parameters->len == 0 || parameters->data[0] == ' ';
}

static bool is_letter_or_digit(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

// Bytes of UTF-8 above ASCII pass here; SMTPUTF8's check and utf8_is_valid
// decide on them, as RFC 6531 3.3 extends atext and sub-domain with them.
static bool is_atext(unsigned char c)
{
    size_t at = 0;
    return is_letter_or_digit(c) || c >= 0x80 || str_find_char(S("!#$%&'*+-/=?^_`{|}~"), (char)c, &at);
}

static bool is_label_char(unsigned char c)
{
    return is_letter_or_digit(c) || c >= 0x80 || c == '-';
}

// is_dot_string says whether text is one or more runs of allowed bytes joined
// by single dots. A label of a domain may not begin or end with a hyphen, nor
// be longer than RFC 1035 2.3.4 allows.
static bool is_dot_string(String text, bool (*allowed)(unsigned char), bool label)
{
    size_t run = 0;
    for (size_t i = 0; i <= text.len; i++) {
        bool boundary = i == text.len || text.data[i] == '.';
        if (boundary) {
            if (run == 0 || (label && (run > MAX_LABEL_BYTES || text.data[i - run] == '-' || text.data[i - 1] == '-'))) {
                return false;
            }
            run = 0;
            continue;
        }
        if (!allowed((unsigned char)text.data[i])) {
            return false;
        }
        run++;
    }
    return true;
}

static bool is_ascii_label_char(unsigned char c)
{
    return c < 0x80 && is_label_char(c);
}

// is_hostname says whether name can name the server in replies and fields:
// an ASCII domain, so it cannot end a line or a field, and an authserv-id
// that a forged Authentication-Results field can be matched against.
static bool is_hostname(String name)
{
    return name.len <= MAX_DOMAIN_BYTES && is_dot_string(name, is_ascii_label_char, true);
}

// is_bare_address says whether domain is only digits and dots, an address
// without the brackets RFC 5321 4.1.3 puts around one, as Postfix refuses it.
static bool is_bare_address(String domain)
{
    for (size_t i = 0; i < domain.len; i++) {
        if (domain.data[i] != '.' && (domain.data[i] < '0' || domain.data[i] > '9')) {
            return false;
        }
    }
    return true;
}

// path_valid accepts a mailbox of RFC 5321 4.1.2, a dot-string at a domain
// name, and postmaster, which 4.5.1 says an MX must take without a domain.
// Quoted local parts, address literals, bare addresses and source routes are
// refused, and so is a local part that begins with a hyphen, as Postfix's
// allow_min_user does, lest a program the address is handed to take it for
// an option.
static bool path_valid(String path)
{
    if (str_equal_ignore_case(path, S("postmaster"))) { // modern-c: allow ascii-text
        return true;
    }
    size_t at = 0;
    if (path.len > MAX_PATH_BYTES || !utf8_is_valid(path) || !str_find_last_char(path, '@', &at)) {
        return false;
    }
    String local = str_slice(path, 0, at);
    String domain = str_slice(path, at + 1, path.len);
    return local.len <= MAX_LOCAL_PART_BYTES && !str_starts_with(local, S("-")) && is_dot_string(local, is_atext, false) &&
           is_dot_string(domain, is_label_char, true) && !is_bare_address(domain);
}

static void command_mail(SmtpSession *session, Arena *arena, String argument, StringBuilder *replies)
{
    if (session->stage == STAGE_CONNECTED) {
        reply(replies, S("503 5.5.1 Send EHLO first"));
        return;
    }
    if (session->stage != STAGE_READY) {
        reply(replies, S("503 5.5.1 Nested MAIL command"));
        return;
    }
    String path;
    String parameters;
    if (!path_parse(argument, S("FROM:"), &path, &parameters) || (path.len > 0 && !path_valid(path))) {
        reply(replies, S("501 5.1.7 Bad sender address syntax"));
        return;
    }
    StringList fields = str_fields(arena, parameters);
    bool smtputf8 = false;
    for (size_t i = 0; i < fields.count; i++) {
        String name;
        String value;
        str_cut(fields.items[i], '=', &name, &value);
        uint64_t size = 0;
        if (str_equal_ignore_case(name, S("SIZE")) && str_parse_u64(value, &size)) { // modern-c: allow ascii-text
            if (size > session->limits.max_message_bytes) {
                reply(replies, S("552 5.3.4 Message size exceeds fixed limit"));
                return;
            }
            continue;
        }
        if (str_equal_ignore_case(name, S("BODY")) && // modern-c: allow ascii-text
            (str_equal_ignore_case(value, S("7BIT")) || str_equal_ignore_case(value, S("8BITMIME")))) { // modern-c: allow ascii-text
            continue;
        }
        if (str_equal_ignore_case(fields.items[i], S("SMTPUTF8"))) { // modern-c: allow ascii-text
            smtputf8 = true;
            continue;
        }
        reply(replies, S("555 5.5.4 Unsupported parameter"));
        return;
    }
    if (!smtputf8 && !is_ascii(path)) {
        reply(replies, S("553 5.6.7 Non-ASCII address without SMTPUTF8"));
        return;
    }
    session->stage = STAGE_MAIL;
    session->smtputf8 = smtputf8;
    session->sender = str_copy(session->transaction, path);
    reply(replies, S("250 2.1.0 OK"));
}

// has_routing says whether a recipient's local part routes the message on,
// user%host or host!user, which would make the server an open relay to a
// program that honours it. Postfix refuses these unless the client is
// trusted (allow_untrusted_routing).
static bool has_routing(String path)
{
    size_t at = path.len;
    unused(str_find_last_char(path, '@', &at));
    return str_contains_any(str_slice(path, 0, at), S("!%"));
}

static void command_rcpt(SmtpSession *session, String argument, StringBuilder *replies)
{
    if (session->stage != STAGE_MAIL && session->stage != STAGE_RECIPIENTS) {
        reply(replies, S("503 5.5.1 Need MAIL first"));
        return;
    }
    String path;
    String parameters;
    if (!path_parse(argument, S("TO:"), &path, &parameters) || !path_valid(path)) {
        reply(replies, S("501 5.1.3 Bad recipient address syntax"));
        return;
    }
    if (parameters.len > 0) {
        reply(replies, S("555 5.5.4 Unsupported parameter"));
        return;
    }
    if (!session->smtputf8 && !is_ascii(path)) {
        reply(replies, S("553 5.6.7 Non-ASCII address without SMTPUTF8"));
        return;
    }
    if (has_routing(path)) {
        reply(replies, S("550 5.7.1 Sender-specified routing refused"));
        return;
    }
    if (session->recipients.count == session->limits.max_recipients) {
        reply(replies, S("452 4.5.3 Too many recipients"));
        return;
    }
    strlist_push(session->transaction, &session->recipients, str_copy(session->transaction, path));
    session->stage = STAGE_RECIPIENTS;
    reply(replies, S("250 2.1.5 OK"));
}

static void command_data(SmtpSession *session, String argument, StringBuilder *replies)
{
    if (argument.len > 0) {
        reply(replies, S("501 5.5.4 DATA takes no argument"));
        return;
    }
    if (session->stage != STAGE_RECIPIENTS) {
        reply(replies, S("503 5.5.1 Need RCPT first"));
        return;
    }
    session->stage = STAGE_DATA;
    session->content = str_builder_create(session->transaction, CONTENT_CAPACITY);
    session->refusal = S("");
    reply(replies, S("354 End data with <CR><LF>.<CR><LF>"));
}

static void command_hello(SmtpSession *session, Arena *arena, bool extended, String argument, StringBuilder *replies)
{
    if (str_trim(argument).len == 0) {
        reply(replies, S("501 5.5.4 Domain required"));
        return;
    }
    transaction_reset(session);
    session->helo.len = 0;
    str_builder_append(&session->helo, argument);
    session->extended = extended;
    if (!extended) {
        reply(replies, str_format(arena, "250 %.*s", (int)session->hostname.len, session->hostname.data));
        return;
    }
    reply(replies, str_format(arena, "250-%.*s", (int)session->hostname.len, session->hostname.data));
    reply(replies, S("250-PIPELINING"));
    reply(replies, S("250-8BITMIME"));
    reply(replies, S("250-SMTPUTF8"));
    reply(replies, S("250-ENHANCEDSTATUSCODES"));
    if (session->config->tls != nullptr && !session->tls_active) {
        reply(replies, S("250-STARTTLS"));
    }
    reply(replies, str_format(arena, "250 SIZE %zu", session->limits.max_message_bytes));
}

// command_starttls answers as Postfix does: STARTTLS is taken at any stage
// and starts the session over, as RFC 3207 4.2 requires, so the client must
// send EHLO again and nothing it said in the clear carries over.
static void command_starttls(SmtpSession *session, String argument, StringBuilder *replies)
{
    if (argument.len > 0) {
        reply(replies, S("501 5.5.4 Syntax: STARTTLS"));
    } else if (session->tls_active) {
        reply(replies, S("554 5.5.1 TLS already active"));
    } else if (session->config->tls == nullptr) {
        reply(replies, S("502 5.5.1 Command not implemented"));
    } else {
        reply(replies, S("220 2.0.0 Ready to start TLS"));
        transaction_reset(session);
        session->stage = STAGE_CONNECTED;
        session->tls_active = true;
        session->tls_starting = true;
    }
}

// is_header says whether a command line is a message header, a name of
// printable characters followed by a colon, as RFC 5322 2.2 has it.
static bool is_header(String line)
{
    for (size_t i = 0; i < line.len; i++) {
        char c = line.data[i];
        if (c == ':') {
            return i > 0;
        }
        if (c <= ' ' || c > '~') {
            return i > 0 && str_starts_with(str_trim(str_slice(line, i, line.len)), S(":"));
        }
    }
    return false;
}

// is_not_smtp says whether a command line is not SMTP at all: a message
// header, an HTTP request, or anything that does not begin with a letter,
// such as the dot of a message the server did not see start. The client and
// server are out of step, so the session ends, as Postfix's default
// smtpd_forbid_cmds ends it.
static bool is_not_smtp(String line, String verb)
{
    bool letter = line.len > 0 && ((line.data[0] >= 'A' && line.data[0] <= 'Z') || (line.data[0] >= 'a' && line.data[0] <= 'z'));
    return (line.len > 0 && !letter) || is_header(line) || str_equal_ignore_case(verb, S("CONNECT")) || // modern-c: allow ascii-text
           str_equal_ignore_case(verb, S("GET")) || str_equal_ignore_case(verb, S("POST")); // modern-c: allow ascii-text
}

static void command(SmtpSession *session, String line, StringBuilder *replies)
{
    if (session->line_too_long) {
        // Servers with a longer limit run the command, so there is no telling
        // what the client meant.
        end(session, replies, S("521 5.5.6 Line too long, closing"));
        return;
    }
    String verb;
    String argument;
    str_cut(line, ' ', &verb, &argument);
    if (is_not_smtp(line, verb)) {
        end(session, replies, S("521 5.5.2 Not SMTP, closing"));
    } else if (str_equal_ignore_case(verb, S("BDAT"))) { // modern-c: allow ascii-text
        // The chunk that follows is message bytes, not commands, and without
        // CHUNKING there is no reading past it.
        end(session, replies, S("521 5.5.1 BDAT without CHUNKING, closing"));
    } else if (str_contains(line, (String){ "\0", 1 })) {
        // Postfix reads a command only up to a NUL and runs what came before
        // it, so servers disagree on what the client asked for.
        end(session, replies, S("521 5.5.2 NUL in command, closing"));
    } else if (has_control_byte(line)) {
        reply(replies, S("500 5.5.2 Invalid character in command"));
    } else if (!utf8_is_valid(line)) {
        reply(replies, S("500 5.5.2 Invalid UTF-8 in command"));
    } else if (str_equal_ignore_case(verb, S("EHLO")) || str_equal_ignore_case(verb, S("HELO"))) { // modern-c: allow ascii-text
        command_hello(session, replies->arena, str_equal_ignore_case(verb, S("EHLO")), argument, replies); // modern-c: allow ascii-text
    } else if (str_equal_ignore_case(verb, S("MAIL"))) { // modern-c: allow ascii-text
        command_mail(session, replies->arena, argument, replies);
    } else if (str_equal_ignore_case(verb, S("RCPT"))) { // modern-c: allow ascii-text
        command_rcpt(session, argument, replies);
    } else if (str_equal_ignore_case(verb, S("DATA"))) { // modern-c: allow ascii-text
        command_data(session, argument, replies);
    } else if (str_equal_ignore_case(verb, S("STARTTLS"))) { // modern-c: allow ascii-text
        command_starttls(session, argument, replies);
    } else if (str_equal_ignore_case(verb, S("RSET"))) { // modern-c: allow ascii-text
        if (session->stage != STAGE_CONNECTED) {
            transaction_reset(session);
        }
        reply(replies, S("250 2.0.0 OK"));
    } else if (str_equal_ignore_case(verb, S("NOOP"))) { // modern-c: allow ascii-text
        reply(replies, S("250 2.0.0 OK"));
    } else if (str_equal_ignore_case(verb, S("VRFY"))) { // modern-c: allow ascii-text
        reply(replies, S("252 2.5.0 Cannot verify"));
    } else if (str_equal_ignore_case(verb, S("QUIT"))) { // modern-c: allow ascii-text
        end(session, replies, S("221 2.0.0 Bye"));
    } else {
        reply(replies, S("500 5.5.2 Unknown command"));
    }
}

// trace_name is the client's EHLO name as the Received field can show it.
// Any byte that cannot be in a domain or address literal becomes '?', lest
// the name pass for the address after it or end the field, and it is cut to
// the length of a domain, on a UTF-8 boundary, to keep the line short.
static String trace_name(SmtpSession *session, Arena *arena)
{
    String name = { session->helo.data, session->helo.len };
    size_t len = name.len;
    if (len > MAX_DOMAIN_BYTES) {
        len = MAX_DOMAIN_BYTES;
        while (len > 0 && ((unsigned char)name.data[len] & 0xC0) == 0x80) {
            len--;
        }
    }
    char *out = arena_push(arena, len);
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name.data[i];
        size_t at = 0;
        bool allowed = is_letter_or_digit(c) || str_find_char(S("-.[]:"), (char)c, &at) || (c >= 0x80 && session->smtputf8);
        out[i] = allowed ? (char)c : '?';
    }
    return (String){ out, len };
}

// received is the trace field RFC 5321 4.4 puts on top of each message the
// server takes, naming the protocol as RFC 3848 and RFC 6531 register it.
// It names a recipient only when there is one, so recipients do not learn
// of each other, as Postfix does.
static String received(SmtpSession *session, Arena *arena)
{
    bool tls = session->tls_active;
    const char *protocol = session->smtputf8 ? (tls ? "UTF8SMTPS" : "UTF8SMTP")
                           : tls             ? "ESMTPS"
                           : session->extended ? "ESMTP"
                                               : "SMTP";
    String name = trace_name(session, arena);
    String address = session->client_address;
    StringBuilder field = str_builder_create(arena, 256);
    str_builder_append_format(&field, "Received: from %.*s ([%s%.*s])\r\n\tby %.*s with %s", (int)name.len, name.data,
                              str_contains(address, S(":")) ? "IPv6:" : "", (int)address.len, address.data,
                              (int)session->hostname.len, session->hostname.data, protocol);
    if (session->recipients.count == 1) {
        String recipient = session->recipients.items[0];
        str_builder_append_format(&field, "\r\n\tfor <%.*s>", (int)recipient.len, recipient.data);
    }
    String date = mail_format_date(arena, clock_wall_ns());
    str_builder_append_format(&field, "; %.*s\r\n", (int)date.len, date.data);
    return str_builder_finish(&field);
}

// remove_comments drops the comments of a structured field's value, RFC
// 5322 3.2.2, nested and with quoted characters, and unfolds it.
static String remove_comments(Arena *arena, String value)
{
    StringBuilder out = str_builder_create(arena, value.len);
    size_t depth = 0;
    for (size_t i = 0; i < value.len; i++) {
        char c = value.data[i];
        if (c == '\\' && depth > 0) {
            i++;
        } else if (c == '(') {
            depth++;
        } else if (c == ')' && depth > 0) {
            depth--;
        } else if (depth == 0 && c != '\r' && c != '\n') {
            str_builder_append_char(&out, c);
        }
    }
    return str_builder_finish(&out);
}

// claims_hostname says whether field, a whole header field, is an
// Authentication-Results field whose authserv-id is hostname.
static bool claims_hostname(Arena *arena, String field, String hostname)
{
    if (!str_equal_ignore_case(mail_header_name(field), S("Authentication-Results"))) { // modern-c: allow ascii-text
        return false;
    }
    String id = str_trim(remove_comments(arena, mail_header_value(field)));
    size_t end = 0;
    if (str_find_char(id, ';', &end)) {
        id = str_trim(str_slice(id, 0, end));
    }
    if (str_find_char(id, ' ', &end) || str_find_char(id, '\t', &end)) {
        id = str_slice(id, 0, end);
    }
    if (id.len >= 2 && id.data[0] == '"' && id.data[id.len - 1] == '"') {
        id = str_slice(id, 1, id.len - 1);
    }
    return str_equal_ignore_case(id, hostname); // modern-c: allow ascii-text
}

// without_forged_results is content without the Authentication-Results
// fields of its header that claim to come from hostname, as RFC 8601 5 asks
// of a border MTA, lest the application trust a result never checked.
static String without_forged_results(Arena *arena, String content, String hostname)
{
    size_t body_start = 0;
    StringList fields = mail_header_fields(arena, content, &body_start);
    StringBuilder out = str_builder_create(arena, content.len);
    size_t at = 0;
    for (size_t i = 0; i < fields.count; i++) {
        String field = fields.items[i];
        if (!claims_hostname(arena, field, hostname)) {
            str_builder_append(&out, field);
        }
        at += field.len;
    }
    str_builder_append(&out, str_slice(content, at, content.len));
    return str_builder_finish(&out);
}

// result_value writes text as a value of Authentication-Results, RFC 8601
// 2.2, quoting it unless it is an address or a token.
static String result_value(Arena *arena, String text)
{
    bool plain = text.len > 0;
    size_t at = 0;
    for (size_t i = 0; i < text.len && plain; i++) {
        unsigned char c = (unsigned char)text.data[i];
        plain = is_letter_or_digit(c) || c >= 0x80 || str_find_char(S("!#$%&'*+-.^_`{|}~@"), (char)c, &at);
    }
    if (plain) {
        return text;
    }
    StringBuilder quoted = str_builder_create(arena, text.len + 2);
    str_builder_append_char(&quoted, '"');
    for (size_t i = 0; i < text.len; i++) {
        if (text.data[i] == '"' || text.data[i] == '\\') {
            str_builder_append_char(&quoted, '\\');
        }
        str_builder_append_char(&quoted, text.data[i]);
    }
    str_builder_append_char(&quoted, '"');
    return str_builder_finish(&quoted);
}

// authentication_results is the field RFC 8601 puts on top of a message
// whose sender the server checked, naming its hostname as the authserv-id, with a
// result for SPF and one for each DKIM signature, RFC 6008 telling them
// apart by the start of b=.
static String authentication_results(SmtpSession *session, Arena *arena, const SmtpMessage *message)
{
    String helo = { session->helo.data, session->helo.len };
    String identity = result_value(arena, session->sender.len > 0 ? session->sender : helo);
    String spf = spf_result_name(message->spf);
    StringBuilder field = str_builder_create(arena, 256);
    str_builder_append_format(&field, "Authentication-Results: %.*s;\r\n\tspf=%.*s %s=%.*s", (int)session->hostname.len,
                              session->hostname.data, (int)spf.len, spf.data,
                              session->sender.len > 0 ? "smtp.mailfrom" : "smtp.helo", (int)identity.len, identity.data);
    if (message->dkim.count == 0) {
        str_builder_append(&field, S(";\r\n\tdkim=none"));
    }
    for (size_t i = 0; i < message->dkim.count; i++) {
        const DkimSignature *signature = &message->dkim.items[i];
        String result = dkim_result_name(signature->result);
        String domain = result_value(arena, signature->domain);
        String selector = result_value(arena, signature->selector);
        String b = result_value(arena, signature->header_b);
        str_builder_append_format(&field, ";\r\n\tdkim=%.*s header.d=%.*s header.s=%.*s header.b=%.*s", (int)result.len,
                                  result.data, (int)domain.len, domain.data, (int)selector.len, selector.data,
                                  (int)b.len, b.data);
    }
    String dmarc = dmarc_result_name(message->dmarc.result);
    str_builder_append_format(&field, ";\r\n\tdmarc=%.*s", (int)dmarc.len, dmarc.data);
    if (message->dmarc.domain.len > 0) {
        String from = result_value(arena, message->dmarc.domain);
        str_builder_append_format(&field, " header.from=%.*s", (int)from.len, from.data);
    }
    str_builder_append(&field, S("\r\n"));
    return str_builder_finish(&field);
}

// spf_domain is the domain SPF checked, RFC 7208 2.4: MAIL FROM's, or the
// EHLO name's for a bounce.
static String spf_domain(SmtpSession *session)
{
    size_t at = 0;
    if (str_find_last_char(session->sender, '@', &at)) {
        return str_slice(session->sender, at + 1, session->sender.len);
    }
    return (String){ session->helo.data, session->helo.len };
}

// check_sender checks the message's sender with SPF, DKIM and DMARC.
static void check_sender(SmtpSession *session, Arena *arena, IpAddress client, String content, SmtpMessage *message)
{
    DnsResolver *dns = session->config->dns;
    String helo = { session->helo.data, session->helo.len };
    message->spf = spf_check(dns, arena, client, session->sender, helo);
    message->dkim = dkim_verify(dns, arena, content, clock_wall_ns() / (int64_t)NS_PER_SECOND);
    ParsedMail mail = mail_parse(arena, content);
    message->dmarc = dmarc_check(dns, arena, &mail, message->spf, spf_domain(session), message->dkim);
}

// deliver hands the message to the application and gives the reply to the
// dot that ended it.
static String deliver(SmtpSession *session)
{
    if (session->refusal.len > 0) {
        return session->refusal;
    }
    Arena *arena = session->transaction;
    SmtpMessage message = {
        .sender = session->sender,
        .recipients = session->recipients,
    };
    String content = str_builder_finish(&session->content);
    String trace = received(session, arena);
    IpAddress client;
    if (session->config->dns != nullptr && ip_parse(session->client_address, &client)) {
        check_sender(session, arena, client, content, &message);
        trace = str_concat(arena, authentication_results(session, arena, &message), trace);
    }
    // A full rejection, RFC 9989 7.2, in its words. The domain is one a
    // policy record was found for, so a host name, which ends no line.
    if (message.dmarc.result == DMARC_FAIL && message.dmarc.policy == DMARC_POLICY_REJECT) {
        return str_format(arena, "550 5.7.1 Email rejected per DMARC policy for %.*s", (int)message.dmarc.domain.len,
                          message.dmarc.domain.data);
    }
    if (session->config->handler == nullptr) {
        return S("250 2.0.0 Message accepted");
    }
    message.raw = str_concat(arena, trace, without_forged_results(arena, content, session->hostname));
    message.mail = mail_parse(arena, message.raw);
    Err err = { 0 };
    return session->config->handler(session->config->context, &message, &err) == ERR_OK
               ? S("250 2.0.0 Message accepted")
               : S("451 4.3.0 Message not accepted, try again later");
}

// data_line takes one line of the message, removing the dot RFC 5321 4.5.2
// stuffs, until the line holding only a dot ends it.
static void data_line(SmtpSession *session, String line, StringBuilder *replies)
{
    if (str_equal(line, S(".")) && !session->line_too_long) {
        String answer = str_copy(replies->arena, deliver(session));
        transaction_reset(session);
        reply(replies, answer);
        return;
    }
    if (session->line_too_long) {
        session->refusal = S("500 5.5.6 Line too long");
    }
    String text = str_trim_prefix(line, S("."));
    if (session->refusal.len == 0 && session->content.len + text.len + 2 > session->limits.max_message_bytes) {
        session->refusal = S("552 5.3.4 Message size exceeds fixed limit");
    }
    if (session->refusal.len == 0) {
        str_builder_append(&session->content, text);
        str_builder_append(&session->content, S("\r\n"));
    }
}

SmtpSession *smtp_session_create(Arena *arena, const SmtpServerConfig *config, String client_address, StringBuilder *replies)
{
    assert(config->hostname.len == 0 || is_hostname(config->hostname));
    SmtpServerLimits limits = limits_with_defaults(config->limits);
    SmtpSession *session = arena_push(arena, sizeof *session);
    *session = (SmtpSession){
        .config = config,
        .limits = limits,
        .hostname = config->hostname.len > 0 ? config->hostname : S("localhost"),
        .stage = STAGE_CONNECTED,
        .line = str_builder_create(arena, limits.max_line_bytes),
        .transaction = arena_create(0),
        .client_address = str_copy(arena, client_address),
        .helo = str_builder_create(arena, limits.max_line_bytes),
    };
    reply(replies, str_format(arena, "220 %.*s ESMTP", (int)session->hostname.len, session->hostname.data));
    return session;
}

void smtp_session_destroy(SmtpSession *session)
{
    arena_destroy(session->transaction);
}

// smtp_session_feed ends lines at CRLF alone. A bare CR or LF anywhere ends the
// session, as Postfix's smtpd_forbid_bare_newline does: a server that ends a
// message at "\n.\n" where the next hop does not lets one message smuggle
// another (CVE-2023-51764). Input after an accepted STARTTLS is dropped:
// it came in the clear, and running it once TLS is up would let a man in the
// middle inject commands into the encrypted session (CVE-2011-0411).
SmtpSessionState smtp_session_feed(SmtpSession *session, String data, StringBuilder *replies)
{
    for (size_t i = 0; i < data.len && session->stage != STAGE_ENDED; i++) {
        char byte = data.data[i];
        if (session->after_cr && byte != '\n') {
            end(session, replies, S("521 5.5.2 Bare CR received"));
            break;
        }
        if (!session->after_cr && byte == '\n') {
            end(session, replies, S("521 5.5.2 Bare LF received"));
            break;
        }
        if (byte == '\r') {
            session->after_cr = true;
            continue;
        }
        if (byte == '\n') {
            String line = { session->line.data, session->line.len };
            if (session->stage == STAGE_DATA) {
                data_line(session, line, replies);
            } else {
                command(session, line, replies);
            }
            session->line.len = 0;
            session->line_too_long = false;
            session->after_cr = false;
            if (session->tls_starting) {
                session->tls_starting = false;
                return SMTP_SESSION_START_TLS;
            }
            continue;
        }
        if (session->line.len == session->limits.max_line_bytes) {
            session->line_too_long = true;
            continue;
        }
        str_builder_append_char(&session->line, byte);
    }
    return session->stage == STAGE_ENDED ? SMTP_SESSION_ENDED : SMTP_SESSION_OPEN;
}

enum { RECEIVE_BUFFER_BYTES = 16384, ACCEPT_POLL_MS = 100, REPLY_CAPACITY = 512 };

struct SmtpServer {
    Arena *arena;
    int listener;
    uint16_t port;
    SmtpServerConfig config;
    Thread acceptor;
    atomic_bool stopping;
    Mutex mutex;
    Cond idle;
    size_t connections; // guarded by mutex
};

// Connection is one client served on a thread of its own. Its arena holds the
// session; scratch holds the replies to one read and is reset after each.
typedef struct Connection {
    SmtpServer *server;
    Arena *arena;
    Arena *scratch;
    int fd;
    TlsConnection *tls; // null until STARTTLS
} Connection;

static void connection_ended(SmtpServer *server)
{
    mutex_lock(&server->mutex);
    server->connections--;
    if (server->connections == 0) {
        cond_broadcast(&server->idle);
    }
    mutex_unlock(&server->mutex);
}

static bool connection_admitted(SmtpServer *server)
{
    mutex_lock(&server->mutex);
    bool admitted = server->connections < server->config.limits.max_connections;
    server->connections += admitted ? 1 : 0;
    mutex_unlock(&server->mutex);
    return admitted;
}

static void connection_close(Connection *connection)
{
    SmtpServer *server = connection->server;
    if (connection->tls != nullptr) {
        tls_close(connection->tls);
    }
    net_close(connection->fd);
    arena_destroy(connection->scratch);
    arena_destroy(connection->arena);
    connection_ended(server);
}

[[nodiscard]] static Error connection_send(Connection *connection, String data)
{
    return connection->tls != nullptr ? tls_write(connection->tls, data, nullptr) : net_send(connection->fd, data, nullptr);
}

[[nodiscard]] static Error connection_receive(Connection *connection, char *buffer, size_t capacity, size_t *got)
{
    return connection->tls != nullptr ? tls_read(connection->tls, buffer, capacity, got, nullptr)
                                      : net_receive(connection->fd, buffer, capacity, got, nullptr);
}

// client_address is the IP address of peer, a host:port from
// net_peer_address, without an IPv6 zone such as %en0, which ip_parse
// refuses, and an IPv4-mapped address, as an IPv4 client of a socket that
// takes both shows, as the IPv4 address it carries.
static bool client_address(Arena *arena, String peer, String *address)
{
    size_t colon = 0;
    if (!str_find_last_char(peer, ':', &colon)) {
        return false;
    }
    String host = str_slice(peer, 0, colon);
    size_t zone = 0;
    if (str_find_char(host, '%', &zone)) {
        host = str_slice(host, 0, zone);
    }
    IpAddress ip;
    if (!ip_parse(host, &ip)) {
        return false;
    }
    static const uint8_t MAPPED_PREFIX[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    if (ip.family == IP_V6 && memcmp(ip.bytes, MAPPED_PREFIX, sizeof MAPPED_PREFIX) == 0) {
        *address = str_format(arena, "%u.%u.%u.%u", ip.bytes[12], ip.bytes[13], ip.bytes[14], ip.bytes[15]);
        return true;
    }
    *address = ip_format(arena, ip);
    return true;
}

static void *serve_connection(void *argument)
{
    Connection *connection = argument;
    SmtpServer *server = connection->server;
    String peer = { 0 };
    String address = { 0 };
    if (net_set_timeouts(connection->fd, (int)(server->config.limits.timeout_seconds * 1000), nullptr) != ERR_OK ||
        net_peer_address(connection->arena, connection->fd, &peer, nullptr) != ERR_OK ||
        !client_address(connection->arena, peer, &address)) {
        connection_close(connection);
        return nullptr;
    }
    StringBuilder replies = str_builder_create(connection->scratch, REPLY_CAPACITY);
    SmtpSession *session = smtp_session_create(connection->arena, &server->config, address, &replies);
    char *buffer = arena_push(connection->arena, RECEIVE_BUFFER_BYTES);
    SmtpSessionState state = SMTP_SESSION_OPEN;
    while (connection_send(connection, str_builder_finish(&replies)) == ERR_OK && state != SMTP_SESSION_ENDED) {
        if (state == SMTP_SESSION_START_TLS &&
            tls_accept(server->config.tls, connection->fd, &connection->tls, nullptr) != ERR_OK) {
            break;
        }
        arena_reset(connection->scratch);
        replies = str_builder_create(connection->scratch, REPLY_CAPACITY);
        size_t got = 0;
        if (connection_receive(connection, buffer, RECEIVE_BUFFER_BYTES, &got) != ERR_OK || got == 0) {
            break;
        }
        state = smtp_session_feed(session, (String){ buffer, got }, &replies);
    }
    smtp_session_destroy(session);
    connection_close(connection);
    return nullptr;
}

static void start_connection(SmtpServer *server, int fd)
{
    Arena *arena = arena_create(0);
    Connection *connection = arena_push(arena, sizeof *connection);
    *connection = (Connection){ .server = server, .arena = arena, .scratch = arena_create(0), .fd = fd };
    Thread thread;
    if (thread_start(&thread, serve_connection, connection, nullptr) != ERR_OK) {
        connection_close(connection);
        return;
    }
    thread_detach(&thread);
}

static void *accept_connections(void *argument)
{
    SmtpServer *server = argument;
    while (!atomic_load(&server->stopping)) {
        int fd = -1;
        if (!net_accept(server->listener, ACCEPT_POLL_MS, &fd)) {
            continue;
        }
        if (!connection_admitted(server)) {
            unused(net_send(fd, S("421 4.3.2 Too many connections\r\n"), nullptr));
            net_close(fd);
            continue;
        }
        start_connection(server, fd);
    }
    return nullptr;
}

[[nodiscard]] static Error listen_on(Arena *arena, String bind_address, int *listener, uint16_t *bound_port, Err *err)
{
    Error e = net_listen(bind_address, listener, err);
    if (e != ERR_OK) {
        return e;
    }
    String address;
    e = net_local_address(arena, *listener, &address, err);
    size_t colon = 0;
    uint64_t parsed = 0;
    if (e == ERR_OK && (!str_find_last_char(address, ':', &colon) ||
                        !str_parse_u64(str_slice(address, colon + 1, address.len), &parsed) || parsed > UINT16_MAX)) {
        e = err_set(err, ERR_PLATFORM, "unexpected local address %.*s", (int)address.len, address.data);
    }
    if (e != ERR_OK) {
        net_close(*listener);
        return e;
    }
    *bound_port = (uint16_t)parsed;
    return ERR_OK;
}

Error smtp_server_create(const SmtpServerConfig *config, SmtpServer **server, Err *err)
{
    if (config->hostname.len > 0 && !is_hostname(config->hostname)) {
        return err_set(err, ERR_INVALID_ARGUMENT, "hostname %.*s is not a domain", (int)config->hostname.len,
                       config->hostname.data);
    }
    if (config->limits.timeout_seconds > INT_MAX / 1000) {
        return err_set(err, ERR_INVALID_ARGUMENT, "timeout of %u seconds is too long", config->limits.timeout_seconds);
    }
    Arena *arena = arena_create(0);
    SmtpServer *created = arena_push(arena, sizeof *created);
    *created = (SmtpServer){ .arena = arena, .config = *config };
    created->config.address = str_copy(arena, config->address);
    created->config.hostname = str_copy(arena, config->hostname);
    created->config.limits = limits_with_defaults(config->limits);
    Error e = listen_on(arena, config->address, &created->listener, &created->port, err);
    if (e != ERR_OK) {
        arena_destroy(arena);
        return e;
    }
    atomic_init(&created->stopping, false);
    mutex_init(&created->mutex);
    cond_init(&created->idle);
    e = thread_start(&created->acceptor, accept_connections, created, err);
    if (e != ERR_OK) {
        net_close(created->listener);
        mutex_destroy(&created->mutex);
        cond_destroy(&created->idle);
        arena_destroy(arena);
        return e;
    }
    *server = created;
    return ERR_OK;
}

uint16_t smtp_server_port(const SmtpServer *server)
{
    return server->port;
}

void smtp_server_destroy(SmtpServer *server)
{
    atomic_store(&server->stopping, true);
    thread_join(&server->acceptor);
    net_close(server->listener);
    mutex_lock(&server->mutex);
    while (server->connections > 0) {
        cond_wait(&server->idle, &server->mutex);
    }
    mutex_unlock(&server->mutex);
    mutex_destroy(&server->mutex);
    cond_destroy(&server->idle);
    arena_destroy(server->arena);
}
