#include "mc/net/dmarc.h"

#include "mail_domain.h"
#include "mail_taglist.h"

enum { MAX_WALK_LABELS = 8, SHORTENED_LABELS = 7 }; // RFC 9989 4.10

// PolicyRecord is a DMARC policy record and the domain it was found for.
typedef struct PolicyRecord {
    String domain;
    MailTags tags;
} PolicyRecord;

// Walk is what a DNS tree walk found, from its start up.
typedef struct Walk {
    PolicyRecord *items;
    size_t count;
    size_t capacity;
    bool failed; // a lookup failed for now
} Walk;

// Checker is one message's check: what it looks up through, the From
// domain's organizational domain once a relaxed alignment needs it, and
// whether a lookup has failed.
typedef struct Checker {
    DnsResolver *resolver;
    Arena *arena;
    String from;
    bool from_has_record;
    Walk above_from; // the walk from the From domain's parent, when it has no record
    String from_organization;
    bool failed;
} Checker;

static size_t label_count(String domain)
{
    domain = str_trim_suffix(domain, S("."));
    return domain.len == 0 ? 0 : str_count_char(domain, '.') + 1;
}

// next_target is the name a tree walk asks about after domain, RFC 9989
// 4.10 steps 3, 4 and 7: the parent, or the rightmost 7 labels of a name of
// 8 or more; empty after the last label.
static String next_target(String domain)
{
    size_t labels = label_count(domain);
    size_t drop = labels >= MAX_WALK_LABELS ? labels - SHORTENED_LABELS : 1;
    for (size_t i = 0; i < drop; i++) {
        size_t dot = 0;
        if (!str_find_char(domain, '.', &dot)) {
            return S("");
        }
        domain = str_slice(domain, dot + 1, domain.len);
    }
    return domain;
}

static char psd(const PolicyRecord *record)
{
    String value = { 0 };
    return mail_taglist_find(&record->tags, "psd", &value) && value.len == 1 ? value.data[0] : 'u';
}

// query_record looks up the DMARC policy record of domain into *record. It
// is false for a lookup that failed for now, and leaves *found false when
// domain has no record, or more than one, which are all discarded.
static bool query_record(Checker *checker, String domain, PolicyRecord *record, bool *found)
{
    *found = false;
    DnsRecords records = { 0 };
    Error e = dns_lookup(checker->resolver, checker->arena, str_concat(checker->arena, S("_dmarc."), domain), DNS_TXT,
                         &records, nullptr);
    if (e == ERR_TIMEOUT || e == ERR_NETWORK) {
        return false;
    }
    size_t valid = 0;
    for (size_t i = 0; e == ERR_OK && i < records.count; i++) {
        MailTags tags;
        // v=DMARC1 must be the first tag, RFC 9989 4.7.
        if (mail_taglist_parse(checker->arena, records.items[i].data, &tags) && tags.count > 0 &&
            str_equal(tags.items[0].name, S("v")) && str_equal(tags.items[0].value, S("DMARC1"))) {
            *record = (PolicyRecord){ .domain = domain, .tags = tags };
            valid++;
        }
    }
    *found = valid == 1;
    return true;
}

// walk is the DNS tree walk of RFC 9989 4.10 from start up: the policy
// records it finds, until one says whether its domain is a public suffix.
static Walk walk(Checker *checker, String start)
{
    Walk found = { 0 };
    for (String target = start; target.len > 0; target = next_target(target)) {
        PolicyRecord record;
        bool exists = false;
        if (!query_record(checker, target, &record, &exists)) {
            found.failed = true;
            checker->failed = true;
            return found;
        }
        if (!exists) {
            continue;
        }
        found.items = arena_grow(checker->arena, found.items, &found.capacity, found.count, sizeof *found.items);
        found.items[found.count++] = record;
        if (psd(&record) == 'n' || psd(&record) == 'y') {
            break;
        }
    }
    return found;
}

// one_below is the name one label below ancestor on the way to descendant.
static String one_below(String descendant, String ancestor)
{
    String rest = str_slice(descendant, 0, descendant.len - str_trim_suffix(ancestor, S(".")).len - 1);
    size_t dot = 0;
    return str_find_last_char(rest, '.', &dot) ? str_slice(descendant, dot + 1, descendant.len) : descendant;
}

// organizational_domain is the domain the records of a walk from start
// select, RFC 9989 4.10.2: one that says it is not a public suffix, the one
// below one that says it is, else the shortest; start when there are none.
static String organizational_domain(const Walk *found, String start)
{
    if (found->count == 0) {
        return start;
    }
    const PolicyRecord *last = &found->items[found->count - 1];
    return psd(last) == 'y' && !mail_domain_equal(last->domain, start) ? one_below(start, last->domain) : last->domain;
}

static String from_organization(Checker *checker)
{
    if (checker->from_organization.len == 0) {
        Walk found = checker->from_has_record ? walk(checker, checker->from) : checker->above_from;
        checker->from_organization = organizational_domain(&found, checker->from);
    }
    return checker->from_organization;
}

// aligned says whether identifier, a domain SPF or DKIM authenticated, is
// aligned with the From domain: the same, or for relaxed alignment of the
// same organizational domain.
static bool aligned(Checker *checker, String identifier, bool strict)
{
    identifier = str_trim_suffix(identifier, S("."));
    if (mail_domain_equal(identifier, checker->from)) {
        return true;
    }
    if (strict || label_count(identifier) == 0) {
        return false;
    }
    Walk found = walk(checker, identifier);
    return !found.failed && mail_domain_equal(organizational_domain(&found, identifier), from_organization(checker));
}

static bool parse_policy(String text, DmarcPolicy *policy)
{
    static const char *const NAMES[] = {
        [DMARC_POLICY_NONE] = "none", [DMARC_POLICY_QUARANTINE] = "quarantine", [DMARC_POLICY_REJECT] = "reject"
    };
    for (size_t i = 0; i < countof(NAMES); i++) {
        if (str_equal(text, S(NAMES[i]))) {
            *policy = (DmarcPolicy)i;
            return true;
        }
    }
    return false;
}

// applied_policy is the policy record's policy for the From domain, RFC 9989
// 4.10.1: p= at the domain itself; below it, sp= when the domain exists and
// np= when it does not, each falling back to the one before. A record with
// a policy that is not valid counts as p=none when it asks for reports, and
// is not applied otherwise.
static bool applied_policy(Checker *checker, const PolicyRecord *record, String from, DmarcPolicy *policy)
{
    String text = { 0 };
    DmarcPolicy p = DMARC_POLICY_NONE;
    bool valid = !mail_taglist_find(&record->tags, "p", &text) || parse_policy(text, &p);
    DmarcPolicy sp = p;
    valid = valid && (!mail_taglist_find(&record->tags, "sp", &text) || parse_policy(text, &sp));
    DmarcPolicy np = sp;
    valid = valid && (!mail_taglist_find(&record->tags, "np", &text) || parse_policy(text, &np));
    if (!valid) {
        *policy = DMARC_POLICY_NONE;
        return mail_taglist_find(&record->tags, "rua", &text) && text.len > 0;
    }
    *policy = p;
    if (!mail_domain_equal(record->domain, from)) {
        DnsRecords records = { 0 };
        bool exists = dns_lookup(checker->resolver, checker->arena, from, DNS_A, &records, nullptr) != ERR_NOT_FOUND;
        *policy = exists ? sp : np;
    }
    if (mail_taglist_find(&record->tags, "t", &text) && str_equal(text, S("y")) && *policy != DMARC_POLICY_NONE) {
        *policy = (DmarcPolicy)(*policy - 1);
    }
    return true;
}

// from_domain is the domain of mail's one From address, RFC 9989 5.3.1;
// false when there is not exactly one.
static bool from_domain(const ParsedMail *mail, String *domain)
{
    size_t fields = 0;
    for (size_t i = 0; i < mail->header_count; i++) {
        fields += str_equal_ignore_case(mail->headers[i].name, S("From")) ? 1 : 0; // modern-c: allow ascii-text
    }
    size_t at = 0;
    if (fields != 1 || mail->from.count != 1 || !str_find_last_char(mail->from.items[0].address, '@', &at)) {
        return false;
    }
    String address = mail->from.items[0].address;
    *domain = str_trim_suffix(str_slice(address, at + 1, address.len), S("."));
    return label_count(*domain) > 0;
}

Dmarc dmarc_check(DnsResolver *resolver, Arena *arena, const ParsedMail *mail, SpfResult spf, String spf_domain,
                  DkimSignatures dkim)
{
    Dmarc dmarc = { .result = DMARC_NONE };
    Checker checker = { .resolver = resolver, .arena = arena };
    if (!from_domain(mail, &dmarc.domain)) {
        return dmarc;
    }
    String from = dmarc.domain;
    checker.from = from;
    PolicyRecord record;
    bool found = false;
    if (!query_record(&checker, from, &record, &found)) {
        dmarc.result = DMARC_TEMPERROR;
        return dmarc;
    }
    checker.from_has_record = found;
    if (!found) {
        Walk above = walk(&checker, next_target(from));
        checker.above_from = above;
        if (above.failed || above.count == 0) {
            dmarc.result = above.failed ? DMARC_TEMPERROR : DMARC_NONE;
            return dmarc;
        }
        // The record of the From domain's organizational domain, else of
        // its public suffix, RFC 9989 4.10.1.
        String organization = organizational_domain(&above, from);
        record = above.items[above.count - 1];
        for (size_t i = 0; i < above.count; i++) {
            if (mail_domain_equal(above.items[i].domain, organization)) {
                record = above.items[i];
            }
        }
    }
    if (!applied_policy(&checker, &record, from, &dmarc.policy)) {
        return dmarc;
    }
    String text = { 0 };
    bool strict_spf = mail_taglist_find(&record.tags, "aspf", &text) && str_equal(text, S("s"));
    bool strict_dkim = mail_taglist_find(&record.tags, "adkim", &text) && str_equal(text, S("s"));
    bool pass = spf == SPF_PASS && aligned(&checker, spf_domain, strict_spf);
    for (size_t i = 0; i < dkim.count && !pass; i++) {
        pass = dkim.items[i].result == DKIM_PASS && aligned(&checker, dkim.items[i].domain, strict_dkim);
    }
    dmarc.result = pass ? DMARC_PASS : checker.failed ? DMARC_TEMPERROR : DMARC_FAIL;
    return dmarc;
}

String dmarc_result_name(DmarcResult result)
{
    static const char *const NAMES[] = {
        [DMARC_NONE] = "none", [DMARC_PASS] = "pass", [DMARC_FAIL] = "fail", [DMARC_TEMPERROR] = "temperror"
    };
    return S(NAMES[result]);
}
