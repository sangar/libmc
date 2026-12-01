#include "test.h"

#include "mc/net/dkim.h"
#include "mc/net/dmarc.h"
#include "mc/net/spf.h"
#include "mc/platform/platform.h"

// SPF, DKIM and DMARC against records the tests' DNS server in test_dns.c
// serves. smtpbed runs the whole RFC 7208 test suite; these cases cover each
// kind of result.

static DnsZoneRecord mail_auth_txt(Arena *arena, const char *name, const char *text)
{
    return (DnsZoneRecord){ name, DNS_TXT, dns_txt_rdata(arena, S(text)) };
}

static void spf_gives_each_result(Test *test)
{
    Arena *arena = test->arena;
    const DnsZoneRecord records[] = {
        mail_auth_txt(arena, "spf.example", "v=spf1 ip4:192.0.2.0/24 -all"),
        mail_auth_txt(arena, "soft.example", "v=spf1 ~all"),
        mail_auth_txt(arena, "neutral.example", "v=spf1 ?all"),
        mail_auth_txt(arena, "include.example", "v=spf1 include:spf.example -all"),
        mail_auth_txt(arena, "a.example", "v=spf1 a -all"),
        { "a.example", DNS_A, { "\xC6\x33\x64\x07", 4 } },
        mail_auth_txt(arena, "loop.example", "v=spf1 include:loop.example -all"),
        mail_auth_txt(arena, "two.example", "v=spf1 -all"),
        mail_auth_txt(arena, "two.example", "v=spf1 +all"),
        { "failing.example", DNS_ZONE_SERVFAIL, { 0 } },
    };
    static const struct {
        const char *client;
        const char *sender;
        const char *helo;
        const char *expected;
    } CASES[] = {
        { "192.0.2.1", "a@spf.example", "mx.example", "pass" },
        { "198.51.100.1", "a@spf.example", "mx.example", "fail" },
        { "::ffff:192.0.2.1", "a@spf.example", "mx.example", "pass" },
        { "198.51.100.1", "a@soft.example", "mx.example", "softfail" },
        { "198.51.100.1", "a@neutral.example", "mx.example", "neutral" },
        { "192.0.2.1", "a@include.example", "mx.example", "pass" },
        { "198.51.100.7", "a@a.example", "mx.example", "pass" },
        { "192.0.2.1", "a@none.example", "mx.example", "none" },
        { "192.0.2.1", "", "spf.example", "pass" },
        { "192.0.2.1", "a@loop.example", "mx.example", "permerror" },
        { "192.0.2.1", "a@two.example", "mx.example", "permerror" },
        { "192.0.2.1", "a@failing.example", "mx.example", "temperror" },
    };
    DnsServer server;
    if (!dns_server_start(test, &server, records, countof(records))) {
        return;
    }
    DnsResolver *resolver = dns_test_resolver(test, &server);
    for (size_t i = 0; resolver != nullptr && i < countof(CASES); i++) {
        IpAddress client;
        test_check(test, ip_parse(S(CASES[i].client), &client), CASES[i].client);
        SpfResult result = spf_check(resolver, arena, client, S(CASES[i].sender), S(CASES[i].helo));
        test_check_str(test, spf_result_name(result), S(CASES[i].expected),
                       str_format(arena, "%s from %s", CASES[i].sender, CASES[i].client).data);
    }
    if (resolver != nullptr) {
        dns_resolver_destroy(resolver);
    }
    dns_server_stop(&server);
}

// The keys of RFC 8463 A.2, and one of 512 bits, which RFC 8301 refuses.
static const char DKIM_RSA_KEY[] = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR"
                                   "iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC"
                                   "DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3"
                                   "Ip3G+2kryOTIKT+l/K4w3QIDAQAB";
static const char DKIM_ED25519_KEY[] = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
static const char DKIM_SHORT_KEY[] = "v=DKIM1; k=rsa; p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAPzul4x2TPXk5rWSuMusb0n6ZDIO9d7ccN5977"
                                     "/F4cGF/LBuwfMHcjMBsjAVqyBVd8lgQEsjpLNJaNTOl9ZDmX0CAwEAAQ==";

static String dkim_results(Arena *arena, DkimSignatures signatures)
{
    StringList names = { 0 };
    for (size_t i = 0; i < signatures.count; i++) {
        strlist_push(arena, &names, dkim_result_name(signatures.items[i].result));
    }
    return str_join(arena, names, S(" "));
}

// dkim_verifies_signed_messages verifies the messages in
// tests/fixtures/dkim, as signed and changed after signing. rfc8463.eml is
// RFC 8463 A.3, signed with Ed25519 and RSA; dkimpy 1.1.8 signed the others
// with RFC 8463 A.1's RSA key, one for each canonicalization, with l= and
// with an i= below d=, so a mistake in canonicalization cannot hide behind
// the same mistake in a signer.
static void dkim_verifies_signed_messages(Test *test)
{
    static const struct {
        const char *name;
        const char *file;
        const char *old; // replaced by new unless nullptr
        const char *new;
        const char *expected;
    } CASES[] = {
        { "rfc 8463 example", "rfc8463.eml", nullptr, nullptr, "neutral pass" },
        { "simple/simple", "simple-simple.eml", nullptr, nullptr, "pass" },
        { "relaxed/simple", "relaxed-simple.eml", nullptr, nullptr, "pass" },
        { "simple/relaxed", "simple-relaxed.eml", nullptr, nullptr, "pass" },
        { "auid below the domain", "subdomain-auid.eml", nullptr, nullptr, "pass" },
        { "body added past l=", "length.eml", "game. \t\r\n\r\n\r\n", "game. \t\r\n\r\n\r\nAdded after signing.\r\n", "pass" },
        { "relaxed field refolded", "relaxed-simple.eml", "Subject:  Is   dinner", "Subject:\r\n Is dinner", "pass" },
        { "relaxed body respaced", "simple-relaxed.eml", "We lost  the game. \t", "We lost the game.", "pass" },
        { "unsigned field added", "simple-simple.eml", "\r\nFrom: Joe", "\r\nX-Added: yes\r\nFrom: Joe", "pass" },
        { "no signature", "simple-simple.eml", "DKIM-Signature:", "X-Signature:", "" },
        { "body changed", "simple-simple.eml", "the game", "the match", "fail" },
        { "signed field changed", "relaxed-simple.eml", "Suzie Q", "Suzie R", "fail" },
        { "simple field respaced", "simple-simple.eml", "Subject:  Is   dinner", "Subject: Is dinner", "fail" },
        { "second from below", "relaxed-simple.eml", "\r\nTo: ", "\r\nFrom: Mallory <m@football.example.com>\r\nTo: ", "fail" },
        { "key missing", "simple-simple.eml", "s=test", "s=missing", "permerror" },
        { "key revoked", "simple-simple.eml", "s=test", "s=revoked", "permerror" },
        { "key too short", "simple-simple.eml", "s=test", "s=short", "permerror" },
        { "key lookup fails for now", "simple-simple.eml", "s=test", "s=failing", "temperror" },
        { "expired", "simple-simple.eml", "v=1;", "v=1; x=1000000000;", "permerror" },
        { "rsa-sha1", "simple-simple.eml", "a=rsa-sha256", "a=rsa-sha1", "permerror" },
        { "from not signed", "simple-simple.eml", "h=from : to", "h=to", "permerror" },
        { "auid outside the domain", "simple-simple.eml", "i=@football.example.com", "i=@example.org", "permerror" },
        { "tag repeated", "simple-simple.eml", "v=1;", "v=1; d=football.example.com;", "permerror" },
    };
    Arena *arena = test->arena;
    const DnsZoneRecord records[] = {
        mail_auth_txt(arena, "test._domainkey.football.example.com", DKIM_RSA_KEY),
        mail_auth_txt(arena, "brisbane._domainkey.football.example.com", DKIM_ED25519_KEY),
        mail_auth_txt(arena, "short._domainkey.football.example.com", DKIM_SHORT_KEY),
        mail_auth_txt(arena, "revoked._domainkey.football.example.com", "v=DKIM1; k=rsa; p="),
        { "failing._domainkey.football.example.com", DNS_ZONE_SERVFAIL, { 0 } },
    };
    DnsServer server;
    if (!dns_server_start(test, &server, records, countof(records))) {
        return;
    }
    DnsResolver *resolver = dns_test_resolver(test, &server);
    int64_t now = clock_wall_ns() / (int64_t)NS_PER_SECOND;
    for (size_t i = 0; resolver != nullptr && i < countof(CASES); i++) {
        String message = { 0 };
        Err err = { 0 };
        String path = str_format(arena, "tests/fixtures/dkim/%s", CASES[i].file);
        if (file_read_all(arena, path, &message, &err) != ERR_OK) {
            test_check(test, false, err.msg);
            continue;
        }
        if (CASES[i].old != nullptr) {
            test_check(test, str_contains(message, S(CASES[i].old)), CASES[i].name);
            message = str_replace_all(arena, message, S(CASES[i].old), S(CASES[i].new));
        }
        test_check_str(test, dkim_results(arena, dkim_verify(resolver, arena, message, now)), S(CASES[i].expected),
                       CASES[i].name);
    }
    if (resolver != nullptr) {
        dns_resolver_destroy(resolver);
    }
    dns_server_stop(&server);
}

static DkimSignatures dmarc_dkim_passes(Arena *arena, const char *domains)
{
    StringList names = str_fields(arena, S(domains));
    DkimSignatures signatures = { .items = arena_push(arena, (names.count + 1) * sizeof(DkimSignature)) };
    for (size_t i = 0; i < names.count; i++) {
        signatures.items[signatures.count++] = (DkimSignature){ .result = DKIM_PASS, .domain = names.items[i] };
    }
    return signatures;
}

static String dmarc_outcome(Arena *arena, Dmarc dmarc)
{
    static const char *const POLICIES[] = {
        [DMARC_POLICY_NONE] = "none", [DMARC_POLICY_QUARANTINE] = "quarantine", [DMARC_POLICY_REJECT] = "reject"
    };
    String result = dmarc_result_name(dmarc.result);
    bool decided = dmarc.result == DMARC_PASS || dmarc.result == DMARC_FAIL;
    return decided ? str_format(arena, "%.*s %s", (int)result.len, result.data, POLICIES[dmarc.policy]) : result;
}

// dmarc_follows_rfc_9989 checks From domains, given SPF and DKIM results,
// through the cases of RFC 9989: the DNS tree walk and its psd= tags, sp=
// and np=, strict alignment, testing, and records that are discarded.
static void dmarc_follows_rfc_9989(Test *test)
{
    static const struct {
        const char *name;
        const char *from; // the From field's value
        SpfResult spf;
        const char *spf_domain;
        const char *dkim; // the domains of DKIM passes
        const char *expected;
    } CASES[] = {
        { "no policy record", "a@nopolicy.example", SPF_PASS, "nopolicy.example", "", "none" },
        { "spf aligned", "a@reject.example", SPF_PASS, "reject.example", "", "pass reject" },
        { "dkim aligned", "a@reject.example", SPF_FAIL, "reject.example", "other.example reject.example", "pass reject" },
        { "nothing aligned", "a@reject.example", SPF_PASS, "other.example", "other.example", "fail reject" },
        { "spf fails", "a@reject.example", SPF_FAIL, "reject.example", "", "fail reject" },
        { "relaxed alignment", "a@news.relaxed.example", SPF_NONE, "", "mail.relaxed.example", "pass quarantine" },
        { "existing subdomain takes sp", "a@news.relaxed.example", SPF_PASS, "other.example", "", "fail quarantine" },
        { "missing subdomain takes np", "a@ghost.np.example", SPF_NONE, "", "", "fail reject" },
        { "strict alignment", "a@strict.example", SPF_PASS, "mail.strict.example", "mail.strict.example", "fail reject" },
        { "strict alignment, same domain", "a@strict.example", SPF_NONE, "", "STRICT.example", "pass reject" },
        { "testing lowers the policy", "a@testing.example", SPF_NONE, "", "", "fail quarantine" },
        { "below a public suffix", "a@a.b.psd.example", SPF_NONE, "", "c.b.psd.example", "pass reject" },
        { "another organization below it", "a@a.b.psd.example", SPF_NONE, "", "x.psd.example", "fail reject" },
        { "psd=n ends the walk", "a@a.mail.n.example", SPF_NONE, "", "n.example", "fail reject" },
        { "two records discarded", "a@two.example", SPF_NONE, "", "", "none" },
        { "version not first", "a@late.example", SPF_NONE, "", "", "none" },
        { "lookup fails for now", "a@failing.example", SPF_PASS, "failing.example", "", "temperror" },
        { "bad policy with reports", "a@reports.example", SPF_FAIL, "reports.example", "", "fail none" },
        { "bad policy without reports", "a@bogus.example", SPF_FAIL, "bogus.example", "", "none" },
        { "deep from domain", "a@a.b.c.d.e.f.g.h.i.deep.example", SPF_NONE, "", "", "fail reject" },
        { "two from fields", "a@reject.example\r\nFrom: b@reject.example", SPF_NONE, "", "", "none" },
        { "from domain in utf-8", "a@blåbær.example", SPF_NONE, "", "", "none" },
    };
    Arena *arena = test->arena;
    const DnsZoneRecord records[] = {
        mail_auth_txt(arena, "_dmarc.reject.example", "v=DMARC1; p=reject"),
        mail_auth_txt(arena, "_dmarc.relaxed.example", "v=DMARC1; p=reject; sp=quarantine"),
        mail_auth_txt(arena, "_dmarc.np.example", "v=DMARC1; p=quarantine; np=reject"),
        mail_auth_txt(arena, "_dmarc.strict.example", "v=DMARC1; p=reject; adkim=s; aspf=s"),
        mail_auth_txt(arena, "_dmarc.testing.example", "v=DMARC1; p=reject; t=y"),
        mail_auth_txt(arena, "_dmarc.psd.example", "v=DMARC1; p=reject; psd=y"),
        mail_auth_txt(arena, "_dmarc.mail.n.example", "v=DMARC1; p=reject; psd=n"),
        mail_auth_txt(arena, "_dmarc.n.example", "v=DMARC1; p=none"),
        mail_auth_txt(arena, "_dmarc.two.example", "v=DMARC1; p=reject"),
        mail_auth_txt(arena, "_dmarc.two.example", "v=DMARC1; p=none"),
        mail_auth_txt(arena, "_dmarc.late.example", "p=reject; v=DMARC1"),
        mail_auth_txt(arena, "_dmarc.reports.example", "v=DMARC1; p=bogus; rua=mailto:dmarc@reports.example"),
        mail_auth_txt(arena, "_dmarc.bogus.example", "v=DMARC1; p=bogus"),
        mail_auth_txt(arena, "_dmarc.deep.example", "v=DMARC1; p=reject"),
        { "news.relaxed.example", DNS_A, { "\xC0\x00\x02\x01", 4 } },
        { "_dmarc.failing.example", DNS_ZONE_SERVFAIL, { 0 } },
    };
    DnsServer server;
    if (!dns_server_start(test, &server, records, countof(records))) {
        return;
    }
    DnsResolver *resolver = dns_test_resolver(test, &server);
    for (size_t i = 0; resolver != nullptr && i < countof(CASES); i++) {
        ParsedMail mail = mail_parse(arena, str_format(arena, "From: %s\r\nSubject: x\r\n\r\nx\r\n", CASES[i].from));
        Dmarc dmarc = dmarc_check(resolver, arena, &mail, CASES[i].spf, S(CASES[i].spf_domain),
                                  dmarc_dkim_passes(arena, CASES[i].dkim));
        test_check_str(test, dmarc_outcome(arena, dmarc), S(CASES[i].expected), CASES[i].name);
    }
    if (resolver != nullptr) {
        dns_resolver_destroy(resolver);
    }
    dns_server_stop(&server);
}

const TestCase MAIL_AUTH_TESTS[] = {
    { "spf_gives_each_result", spf_gives_each_result },
    { "dkim_verifies_signed_messages", dkim_verifies_signed_messages },
    { "dmarc_follows_rfc_9989", dmarc_follows_rfc_9989 },
    { nullptr, nullptr },
};
