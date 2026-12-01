#include "test.h"

#include "mc/net/smtp_server.h"
#include "mc/platform/platform.h"

#define SMTP_HELLO "EHLO client.example\r\n"
#define SMTP_TRANSACTION SMTP_HELLO "MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.net>\r\n"

// SmtpInbox is what a handler was given, copied out before it returned.
typedef struct SmtpInbox {
    Arena *arena;
    size_t count;
    String sender;
    StringList recipients;
    String raw;
    String subject;
    Error answer; // what the handler returns
} SmtpInbox;

[[nodiscard]] static Error smtp_inbox_take(void *context, const SmtpMessage *message, Err *err)
{
    SmtpInbox *inbox = context;
    inbox->count++;
    inbox->sender = str_copy(inbox->arena, message->sender);
    inbox->recipients = (StringList){ 0 };
    for (size_t i = 0; i < message->recipients.count; i++) {
        strlist_push(inbox->arena, &inbox->recipients, str_copy(inbox->arena, message->recipients.items[i]));
    }
    inbox->raw = str_copy(inbox->arena, message->raw);
    inbox->subject = str_copy(inbox->arena, message->mail.subject);
    return inbox->answer == ERR_OK ? ERR_OK : err_set(err, inbox->answer, "the handler refused");
}

// smtp_codes is the code of each reply in replies, space-separated, a
// multiline reply counting once.
static String smtp_codes(Arena *arena, String replies)
{
    StringList codes = { 0 };
    StringList lines = str_split(arena, replies, '\n');
    for (size_t i = 0; i < lines.count; i++) {
        String line = lines.items[i];
        if (line.len >= 4 && line.data[3] == ' ') {
            strlist_push(arena, &codes, str_slice(line, 0, 3));
        }
    }
    return str_join(arena, codes, S(" "));
}

// smtp_converse feeds conversation to a session as one piece, as a client
// that pipelines everything sends it, and gives every reply.
static String smtp_converse(Test *test, const SmtpServerConfig *config, String conversation, SmtpSessionState *state)
{
    StringBuilder replies = str_builder_create(test->arena, 256);
    SmtpSession *session = smtp_session_create(test->arena, config, S("192.0.2.1"), &replies);
    SmtpSessionState reached = smtp_session_feed(session, conversation, &replies);
    smtp_session_destroy(session);
    if (state != nullptr) {
        *state = reached;
    }
    return str_builder_finish(&replies);
}

static void smtp_server_delivers_a_message(Test *test)
{
    SmtpInbox inbox = { .arena = test->arena };
    SmtpServerConfig config = { .hostname = S("mx.example"), .handler = smtp_inbox_take, .context = &inbox };
    String conversation = S("EHLO client.example\r\nMAIL FROM:<a@example.com> SMTPUTF8\r\nRCPT TO:<ærlig@blåbær.example>\r\n"
                            "DATA\r\nSubject: Blåbær på øya\r\n\r\n..hello\r\n.\r\nQUIT\r\n");
    String replies = smtp_converse(test, &config, conversation, nullptr);
    test_check_str(test, smtp_codes(test->arena, replies), S("220 250 250 250 354 250 221"), "each command answered");
    test_check(test, str_starts_with(replies, S("220 mx.example ESMTP\r\n250-mx.example\r\n")),
               "the greeting and EHLO name the server");
    test_check(test, str_contains(replies, S("250 SIZE 1048576\r\n")), "limits left zero take the defaults");
    test_check(test, str_contains(replies, S("\r\n250 2.0.0 Message accepted\r\n")), "the dot is answered once it is taken");
    test_check(test, inbox.count == 1, "the handler takes the message");
    test_check_str(test, inbox.sender, S("a@example.com"), "with the sender");
    test_check(test, inbox.recipients.count == 1 && str_equal(inbox.recipients.items[0], S("ærlig@blåbær.example")),
               "and the recipient in UTF-8");
    test_check(test,
               str_starts_with(inbox.raw, S("Received: from client.example ([192.0.2.1])\r\n\tby mx.example with UTF8SMTP"
                                            "\r\n\tfor <ærlig@blåbær.example>; ")),
               "a Received field on top");
    test_check(test, str_ends_with(inbox.raw, S("\r\nSubject: Blåbær på øya\r\n\r\n.hello\r\n")),
               "the content with the stuffed dot removed");
    test_check_str(test, inbox.subject, S("Blåbær på øya"), "read by mail_parse");

    config.hostname = S("");
    test_check(test, str_starts_with(smtp_converse(test, &config, S(""), nullptr), S("220 localhost ESMTP\r\n")),
               "an empty hostname is localhost");
}

static void smtp_server_answers_451_when_the_handler_fails(Test *test)
{
    SmtpInbox inbox = { .arena = test->arena, .answer = ERR_IO };
    SmtpServerConfig config = { .handler = smtp_inbox_take, .context = &inbox };
    String replies = smtp_converse(test, &config, S(SMTP_TRANSACTION "DATA\r\nx\r\n.\r\n"), nullptr);
    test_check(test, str_ends_with(replies, S("\r\n451 4.3.0 Message not accepted, try again later\r\n")),
               "the client tries again later");
}

static void smtp_server_refuses_smuggling(Test *test)
{
    SmtpInbox inbox = { .arena = test->arena };
    SmtpServerConfig config = { .handler = smtp_inbox_take, .context = &inbox };
    SmtpSessionState state = SMTP_SESSION_OPEN;
    String replies = smtp_converse(
        test, &config, S(SMTP_TRANSACTION "DATA\r\nx\n.\nMAIL FROM:<evil@example.com>\r\n.\r\n"), &state);
    test_check_str(test, smtp_codes(test->arena, replies), S("220 250 250 250 354 521"), "a bare LF ends the session");
    test_check(test, state == SMTP_SESSION_ENDED && inbox.count == 0, "and no message is taken");
}

static void smtp_server_drops_plaintext_after_starttls(Test *test)
{
    String certificate = { 0 };
    String key = { 0 };
    TlsServer *tls = nullptr;
    Err err = { 0 };
    bool made = tls_self_signed(test->arena, S("localhost"), 1, &certificate, &key, &err) == ERR_OK &&
                tls_server_create(&(TlsServerConfig){ .certificate_pem = certificate, .key_pem = key }, &tls, &err) ==
                    ERR_OK;
    test_check(test, made, err.msg);
    if (!made) {
        return;
    }
    SmtpServerConfig config = { .tls = tls };
    SmtpSessionState state = SMTP_SESSION_OPEN;
    String replies = smtp_converse(test, &config, S(SMTP_HELLO "STARTTLS\r\nRSET\r\n"), &state);
    test_check(test, str_contains(replies, S("250-STARTTLS\r\n")), "EHLO offers STARTTLS");
    test_check_str(test, smtp_codes(test->arena, replies), S("220 250 220"), "RSET pipelined after it is not run");
    test_check(test, state == SMTP_SESSION_START_TLS, "the handshake comes next");
    tls_server_destroy(tls);
}

static void smtp_server_removes_forged_results(Test *test)
{
    SmtpInbox inbox = { .arena = test->arena };
    SmtpServerConfig config = { .hostname = S("mx.example"), .handler = smtp_inbox_take, .context = &inbox };
    String content = S("Authentication-Results: mx.example; spf=pass\r\n"
                       "Authentication-Results: other.example; spf=pass\r\n"
                       "Authentication-Results: (a comment) \"MX.example\"; dkim=pass\r\n"
                       "Subject: x\r\n\r\nx\r\n");
    unused(smtp_converse(test, &config, str_format(test->arena, SMTP_TRANSACTION "DATA\r\n%.*s.\r\n",
                                                   (int)content.len, content.data),
                         nullptr));
    test_check(test, !str_contains(inbox.raw, S("mx.example; spf")) && !str_contains(inbox.raw, S("MX.example")),
               "results claimed in the server's name are removed");
    test_check(test, str_contains(inbox.raw, S("Authentication-Results: other.example; spf=pass\r\n")),
               "another server's are kept");
}

static void smtp_server_checks_the_sender(Test *test)
{
    Arena *arena = test->arena;
    const DnsZoneRecord records[] = {
        { "spf.example", DNS_TXT, dns_txt_rdata(arena, S("v=spf1 ip4:192.0.2.1 -all")) },
        { "_dmarc.spf.example", DNS_TXT, dns_txt_rdata(arena, S("v=DMARC1; p=reject")) },
        { "_dmarc.reject.example", DNS_TXT, dns_txt_rdata(arena, S("v=DMARC1; p=reject")) },
    };
    DnsServer server;
    if (!dns_server_start(test, &server, records, countof(records))) {
        return;
    }
    DnsResolver *resolver = dns_test_resolver(test, &server);
    if (resolver == nullptr) {
        dns_server_stop(&server);
        return;
    }
    SmtpInbox inbox = { .arena = arena };
    SmtpServerConfig config = {
        .hostname = S("mx.example"), .dns = resolver, .handler = smtp_inbox_take, .context = &inbox
    };
    String replies = smtp_converse(test, &config,
                                   S(SMTP_HELLO "MAIL FROM:<a@spf.example>\r\nRCPT TO:<b@example.net>\r\n"
                                                "DATA\r\nFrom: a@spf.example\r\n\r\nx\r\n.\r\n"),
                                   nullptr);
    test_check_str(test, smtp_codes(arena, replies), S("220 250 250 250 354 250"), "an aligned SPF pass is taken");
    test_check(test,
               str_starts_with(inbox.raw, S("Authentication-Results: mx.example;\r\n\tspf=pass smtp.mailfrom=a@spf.example;"
                                            "\r\n\tdkim=none;\r\n\tdmarc=pass header.from=spf.example\r\nReceived: ")),
               "with the results on top");

    replies = smtp_converse(test, &config,
                            S(SMTP_HELLO "MAIL FROM:<a@reject.example>\r\nRCPT TO:<b@example.net>\r\n"
                                         "DATA\r\nFrom: a@reject.example\r\n\r\nx\r\n.\r\n"),
                            nullptr);
    test_check(test, str_ends_with(replies, S("550 5.7.1 Email rejected per DMARC policy for reject.example\r\n")),
               "a DMARC fail under p=reject is refused");
    test_check(test, inbox.count == 1, "and not handed over");
    dns_resolver_destroy(resolver);
    dns_server_stop(&server);
}

// smtp_receive_all reads from fd until the server closes it.
static String smtp_receive_all(Arena *arena, int fd)
{
    StringBuilder received = str_builder_create(arena, 512);
    char buffer[512];
    size_t got = 0;
    while (net_receive(fd, buffer, sizeof buffer, &got, nullptr) == ERR_OK && got > 0) {
        str_builder_append(&received, (String){ buffer, got });
    }
    return str_builder_finish(&received);
}

// smtp_server_serves_connections gives the handler, which runs on a
// connection's thread, an arena of its own, and reads what it took only once
// smtp_server_destroy has waited for the connections to end.
static void smtp_server_serves_connections(Test *test)
{
    SmtpInbox inbox = { .arena = arena_create(0) };
    SmtpServerConfig config = {
        .address = S("127.0.0.1:0"),
        .limits = { .max_connections = 1, .timeout_seconds = 5 },
        .handler = smtp_inbox_take,
        .context = &inbox,
    };
    SmtpServer *server = nullptr;
    Err err = { 0 };
    test_check(test, smtp_server_create(&config, &server, &err) == ERR_OK, err.msg);
    if (server == nullptr) {
        arena_destroy(inbox.arena);
        return;
    }
    String port = str_format(test->arena, "%u", smtp_server_port(server));
    int first = -1;
    int second = -1;
    char greeting[64];
    size_t got = 0;
    bool connected = net_connect(S("127.0.0.1"), port, 1000, &first, &err) == ERR_OK &&
                     net_set_timeouts(first, 5000, &err) == ERR_OK &&
                     net_receive(first, greeting, sizeof greeting, &got, &err) == ERR_OK &&
                     net_connect(S("127.0.0.1"), port, 1000, &second, &err) == ERR_OK &&
                     net_set_timeouts(second, 5000, &err) == ERR_OK;
    test_check(test, connected, err.msg);
    if (connected) {
        test_check_str(test, smtp_codes(test->arena, smtp_receive_all(test->arena, second)), S("421"),
                       "a client past max_connections is turned away");
        test_check(test, net_send(first, S(SMTP_TRANSACTION "DATA\r\nx\r\n.\r\nQUIT\r\n"), &err) == ERR_OK, err.msg);
        test_check_str(test, smtp_codes(test->arena, smtp_receive_all(test->arena, first)), S("250 250 250 354 250 221"),
                       "a client within it is served");
    }
    if (first >= 0) {
        net_close(first);
    }
    if (second >= 0) {
        net_close(second);
    }
    smtp_server_destroy(server);
    test_check(test, inbox.count == 1, "and its message taken");
    arena_destroy(inbox.arena);
}

static void smtp_server_takes_defaults_and_refuses_a_bad_hostname(Test *test)
{
    SmtpInbox inbox = { .arena = arena_create(0) };
    SmtpServerConfig config = {
        .address = S(":0"), .hostname = S("mx.example"), .handler = smtp_inbox_take, .context = &inbox
    };
    SmtpServer *server = nullptr;
    Err err = { 0 };
    test_check(test, smtp_server_create(&config, &server, &err) == ERR_OK, err.msg);
    if (server != nullptr) {
        int fd = -1;
        bool connected = net_connect(S("127.0.0.1"), str_format(test->arena, "%u", smtp_server_port(server)), 1000, &fd,
                                     &err) == ERR_OK &&
                         net_set_timeouts(fd, 5000, &err) == ERR_OK &&
                         net_send(fd, S(SMTP_TRANSACTION "DATA\r\nx\r\n.\r\nQUIT\r\n"), &err) == ERR_OK;
        test_check(test, connected, err.msg);
        if (connected) {
            String replies = smtp_receive_all(test->arena, fd);
            test_check(test, str_starts_with(replies, S("220 mx.example ESMTP\r\n")) && str_ends_with(replies, S("221 2.0.0 Bye\r\n")),
                       "a server whose limits are all zero serves a client");
        }
        if (fd >= 0) {
            net_close(fd);
        }
        smtp_server_destroy(server);
        test_check(test, inbox.count == 1 && str_starts_with(inbox.raw, S("Received: from client.example ([127.0.0.1])")),
                   "an IPv4 client of a server on every interface shows as IPv4");
    }
    arena_destroy(inbox.arena);
    const char *const bad[] = { "mx.example\r\n250 forged", "mx example", "mx.example;", "blåbær.example", "-mx.example" };
    for (size_t i = 0; i < countof(bad); i++) {
        config.hostname = S(bad[i]);
        test_check(test, smtp_server_create(&config, &server, nullptr) == ERR_INVALID_ARGUMENT, bad[i]);
    }
    config.hostname = S("mx.example");
    config.limits.timeout_seconds = UINT32_MAX;
    test_check(test, smtp_server_create(&config, &server, nullptr) == ERR_INVALID_ARGUMENT, "a timeout too long");
}

const TestCase SMTP_SERVER_TESTS[] = {
    { "smtp_server_delivers_a_message", smtp_server_delivers_a_message },
    { "smtp_server_answers_451_when_the_handler_fails", smtp_server_answers_451_when_the_handler_fails },
    { "smtp_server_refuses_smuggling", smtp_server_refuses_smuggling },
    { "smtp_server_drops_plaintext_after_starttls", smtp_server_drops_plaintext_after_starttls },
    { "smtp_server_removes_forged_results", smtp_server_removes_forged_results },
    { "smtp_server_checks_the_sender", smtp_server_checks_the_sender },
    { "smtp_server_serves_connections", smtp_server_serves_connections },
    { "smtp_server_takes_defaults_and_refuses_a_bad_hostname", smtp_server_takes_defaults_and_refuses_a_bad_hostname },
    { nullptr, nullptr },
};
