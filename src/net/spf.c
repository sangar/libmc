#include "mc/net/spf.h"

#include "mail_domain.h"
#include "mc/core/base.h"

enum {
    MAX_DNS_TERMS = 10, // RFC 7208 4.6.4
    MAX_VOID_LOOKUPS = 2,
    MAX_MX_NAMES = 10,
    MAX_PTR_NAMES = 10,
    MAX_DOMAIN_BYTES = 253,
    MAX_LABEL_BYTES = 63,
};

// Spf is one evaluation: the identity checked and what it has used of the
// limits, which span every record it includes or is redirected to.
typedef struct Spf {
    DnsResolver *resolver;
    Arena *arena;
    IpAddress client;
    String sender; // local-part@domain, postmaster when there is no local part
    String local_part;
    String sender_domain;
    String helo;
    size_t dns_terms;
    size_t void_lookups;
} Spf;

typedef enum Mechanism {
    MECHANISM_ALL,
    MECHANISM_INCLUDE,
    MECHANISM_A,
    MECHANISM_MX,
    MECHANISM_PTR,
    MECHANISM_IP4,
    MECHANISM_IP6,
    MECHANISM_EXISTS,
} Mechanism;

typedef struct Directive {
    SpfResult qualifier;
    Mechanism mechanism;
    String domain_spec; // empty for the domain being checked
    IpAddress network;  // ip4 and ip6
    unsigned prefix4;   // a, mx and ip4
    unsigned prefix6;   // a, mx and ip6
} Directive;

typedef struct Record {
    Directive *directives;
    size_t count;
    size_t capacity;
    bool has_redirect;
    String redirect;
    bool has_exp;
} Record;

typedef enum Match { MATCH_NO, MATCH_YES, MATCH_TEMPERROR, MATCH_PERMERROR } Match;

typedef enum Lookup { LOOKUP_FOUND, LOOKUP_VOID, LOOKUP_FAILED } Lookup;

static bool is_alpha(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static char lower(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// is_domain says whether name has two labels or more, each of 1 to 63 bytes,
// as 4.3 asks of a domain before looking it up; a final dot is allowed.
static bool is_domain(String name)
{
    name = str_trim_suffix(name, S("."));
    if (name.len == 0 || name.len > MAX_DOMAIN_BYTES || !str_contains(name, S("."))) {
        return false;
    }
    size_t label = 0;
    for (size_t i = 0; i <= name.len; i++) {
        if (i < name.len && name.data[i] != '.') {
            label++;
            continue;
        }
        if (label == 0 || label > MAX_LABEL_BYTES) {
            return false;
        }
        label = 0;
    }
    return true;
}

// lookup asks for name's records of type. A name that does not exist, or
// cannot be one, counts as one without records, as section 5 has evaluation
// go on after a Name Error; a timeout or a server's failure is a failure.
static Lookup lookup(Spf *spf, String name, DnsType type, DnsRecords *records)
{
    *records = (DnsRecords){ 0 };
    Error e = dns_lookup(spf->resolver, spf->arena, name, type, records, nullptr);
    if (e == ERR_OK && records->count > 0) {
        return LOOKUP_FOUND;
    }
    return e == ERR_OK || e == ERR_NOT_FOUND || e == ERR_INVALID_ARGUMENT ? LOOKUP_VOID : LOOKUP_FAILED;
}

static bool dns_term_allowed(Spf *spf)
{
    return ++spf->dns_terms <= MAX_DNS_TERMS;
}

static bool void_lookup_allowed(Spf *spf)
{
    return ++spf->void_lookups <= MAX_VOID_LOOKUPS;
}

// MacroToken is one piece of a macro-string, RFC 7208 7.1: literal text, or
// a macro with its transformers and delimiters.
typedef struct MacroToken {
    bool expand;    // a macro or an escape such as %%, macro-expand in the ABNF
    String literal; // the text, or what an escape stands for
    char letter;    // the macro's, 0 for text or an escape
    size_t digits;
    bool reverse;
    String delimiters;
} MacroToken;

// next_token reads the token at *at; false for a syntax error.
static bool next_token(String text, size_t *at, MacroToken *token)
{
    *token = (MacroToken){ 0 };
    size_t start = *at;
    char c = text.data[start];
    if (c != '%') {
        size_t end = start;
        while (end < text.len && text.data[end] != '%' && text.data[end] >= 0x21 && text.data[end] <= 0x7E) {
            end++;
        }
        token->literal = str_slice(text, start, end);
        *at = end;
        return end > start;
    }
    if (start + 1 == text.len) {
        return false;
    }
    char escape = text.data[start + 1];
    *at = start + 2;
    token->expand = true;
    if (escape == '%' || escape == '_' || escape == '-') {
        token->literal = escape == '%' ? S("%") : escape == '_' ? S(" ") : S("%20");
        return true;
    }
    size_t close = 0;
    if (escape != '{' || !str_find_char(str_slice(text, start, text.len), '}', &close) || close < 3) {
        return false;
    }
    String body = str_slice(text, start + 2, start + close);
    *at = start + close + 1;
    token->letter = body.data[0];
    size_t i = 1;
    bool has_digits = false;
    while (i < body.len && is_digit(body.data[i])) {
        token->digits = token->digits < 1000 ? token->digits * 10 + (size_t)(body.data[i] - '0') : token->digits;
        has_digits = true;
        i++;
    }
    if (i < body.len && lower(body.data[i]) == 'r') {
        token->reverse = true;
        i++;
    }
    token->delimiters = str_slice(body, i, body.len);
    size_t found = 0;
    for (size_t j = 0; j < token->delimiters.len; j++) {
        if (!str_find_char(S(".-+,/_="), token->delimiters.data[j], &found)) {
            return false;
        }
    }
    return !has_digits || token->digits > 0;
}

// is_macro_string says whether text is a macro-string whose macros take only
// letters of letters, case aside.
static bool is_macro_string(String text, String letters, bool *ends_in_macro)
{
    *ends_in_macro = false;
    size_t found = 0;
    for (size_t at = 0; at < text.len;) {
        MacroToken token;
        if (!next_token(text, &at, &token) ||
            (token.letter != 0 && !str_find_char(letters, lower(token.letter), &found))) {
            return false;
        }
        *ends_in_macro = token.expand;
    }
    return true;
}

// is_toplabel says whether label can end a domain-spec, RFC 7208 7.1: letters
// and digits with a letter among them, or with an inner hyphen.
static bool is_toplabel(String label)
{
    if (label.len == 0 || label.data[0] == '-' || label.data[label.len - 1] == '-') {
        return false;
    }
    bool letter_or_hyphen = false;
    for (size_t i = 0; i < label.len; i++) {
        char c = label.data[i];
        if (!is_alpha(c) && !is_digit(c) && c != '-') {
            return false;
        }
        letter_or_hyphen = letter_or_hyphen || is_alpha(c) || c == '-';
    }
    return letter_or_hyphen;
}

// is_domain_spec says whether spec is a domain-spec, RFC 7208 7.1: a
// macro-string ending in a macro or in a dot and a toplabel.
static bool is_domain_spec(String spec)
{
    bool ends_in_macro = false;
    if (spec.len == 0 || !is_macro_string(spec, S("slodiphv"), &ends_in_macro)) {
        return false;
    }
    if (ends_in_macro) {
        return true;
    }
    String name = str_trim_suffix(spec, S("."));
    size_t dot = 0;
    return str_find_last_char(name, '.', &dot) && is_toplabel(str_slice(name, dot + 1, name.len));
}

// parse_prefix reads a CIDR length of no more than max bits, written without
// leading zeros.
static bool parse_prefix(String digits, unsigned max, unsigned *prefix)
{
    uint64_t value = 0;
    if (digits.len == 0 || digits.len > 3 || (digits.len > 1 && digits.data[0] == '0') ||
        !str_parse_u64(digits, &value) || value > max) {
        return false;
    }
    *prefix = (unsigned)value;
    return true;
}

// trailing_prefix takes "/N" off the end of text, when text ends with a
// slash and digits, and says whether it did; *ok is false for a bad length.
static bool trailing_prefix(String *text, String slash, unsigned max, unsigned *prefix, bool *ok)
{
    size_t start = text->len;
    while (start > 0 && is_digit(text->data[start - 1])) {
        start--;
    }
    if (start == text->len || start < slash.len || !str_equal(str_slice(*text, start - slash.len, start), slash)) {
        return false;
    }
    *ok = *ok && parse_prefix(str_slice(*text, start, text->len), max, prefix);
    *text = str_slice(*text, 0, start - slash.len);
    return true;
}

// parse_target reads what follows a mechanism's name: an optional
// ":domain-spec", required when required is set.
static bool parse_target(String rest, bool required, String *domain_spec)
{
    if (rest.len == 0) {
        return !required;
    }
    *domain_spec = str_slice(rest, 1, rest.len);
    return rest.data[0] == ':' && is_domain_spec(*domain_spec);
}

static bool parse_network(String rest, IpFamily family, Directive *directive)
{
    if (!str_starts_with(rest, S(":"))) {
        return false;
    }
    String text = str_slice(rest, 1, rest.len);
    unsigned max = family == IP_V4 ? 32 : 128;
    unsigned *prefix = family == IP_V4 ? &directive->prefix4 : &directive->prefix6;
    bool ok = true;
    unused(trailing_prefix(&text, S("/"), max, prefix, &ok));
    return ok && ip_parse(text, &directive->network) && directive->network.family == family;
}

static bool parse_directive(Arena *arena, String term, Record *record)
{
    Directive directive = { .qualifier = SPF_PASS, .prefix4 = 32, .prefix6 = 128 };
    switch (term.data[0]) {
    case '+':
        term = str_slice(term, 1, term.len);
        break;
    case '-':
        directive.qualifier = SPF_FAIL;
        term = str_slice(term, 1, term.len);
        break;
    case '~':
        directive.qualifier = SPF_SOFTFAIL;
        term = str_slice(term, 1, term.len);
        break;
    case '?':
        directive.qualifier = SPF_NEUTRAL;
        term = str_slice(term, 1, term.len);
        break;
    default:
        break;
    }
    size_t name_end = 0;
    while (name_end < term.len && term.data[name_end] != ':' && term.data[name_end] != '/') {
        name_end++;
    }
    String name = str_lower_ascii(arena, str_slice(term, 0, name_end)); // modern-c: allow ascii-text
    String rest = str_slice(term, name_end, term.len);
    bool ok = true;
    if (str_equal(name, S("all"))) {
        directive.mechanism = MECHANISM_ALL;
        ok = rest.len == 0;
    } else if (str_equal(name, S("include")) || str_equal(name, S("exists"))) {
        directive.mechanism = str_equal(name, S("include")) ? MECHANISM_INCLUDE : MECHANISM_EXISTS;
        ok = parse_target(rest, true, &directive.domain_spec);
    } else if (str_equal(name, S("a")) || str_equal(name, S("mx"))) {
        directive.mechanism = str_equal(name, S("a")) ? MECHANISM_A : MECHANISM_MX;
        unused(trailing_prefix(&rest, S("//"), 128, &directive.prefix6, &ok));
        unused(trailing_prefix(&rest, S("/"), 32, &directive.prefix4, &ok));
        ok = ok && parse_target(rest, false, &directive.domain_spec);
    } else if (str_equal(name, S("ptr"))) {
        directive.mechanism = MECHANISM_PTR;
        ok = parse_target(rest, false, &directive.domain_spec);
    } else if (str_equal(name, S("ip4")) || str_equal(name, S("ip6"))) {
        directive.mechanism = str_equal(name, S("ip4")) ? MECHANISM_IP4 : MECHANISM_IP6;
        ok = parse_network(rest, str_equal(name, S("ip4")) ? IP_V4 : IP_V6, &directive);
    } else {
        ok = false;
    }
    if (ok) {
        record->directives =
            arena_grow(arena, record->directives, &record->capacity, record->count, sizeof *record->directives);
        record->directives[record->count++] = directive;
    }
    return ok;
}

static bool is_modifier_name(String name)
{
    if (name.len == 0 || !is_alpha(name.data[0])) {
        return false;
    }
    for (size_t i = 1; i < name.len; i++) {
        char c = name.data[i];
        if (!is_alpha(c) && !is_digit(c) && c != '-' && c != '_' && c != '.') {
            return false;
        }
    }
    return true;
}

static bool parse_modifier(String name, String value, Record *record)
{
    bool ends_in_macro = false;
    if (str_equal_ignore_case(name, S("redirect"))) { // modern-c: allow ascii-text
        bool first = !record->has_redirect;
        record->has_redirect = true;
        record->redirect = value;
        return first && is_domain_spec(value);
    }
    if (str_equal_ignore_case(name, S("exp"))) { // modern-c: allow ascii-text
        bool first = !record->has_exp;
        record->has_exp = true;
        return first && is_domain_spec(value);
    }
    return is_modifier_name(name) && is_macro_string(value, S("slodiphcrtv"), &ends_in_macro);
}

// parse_record reads the terms after "v=spf1". A syntax error anywhere is a
// permerror before any term is evaluated, RFC 7208 4.6.
static bool parse_record(Arena *arena, String text, Record *record)
{
    StringList terms = str_split(arena, text, ' ');
    for (size_t i = 1; i < terms.count; i++) {
        String term = terms.items[i];
        size_t name_end = 0;
        while (name_end < term.len && term.data[name_end] != ':' && term.data[name_end] != '/' &&
               term.data[name_end] != '=') {
            name_end++;
        }
        bool ok = term.len == 0 ||
                  (name_end < term.len && term.data[name_end] == '='
                       ? parse_modifier(str_slice(term, 0, name_end), str_slice(term, name_end + 1, term.len), record)
                       : parse_directive(arena, term, record));
        if (!ok) {
            return false;
        }
    }
    return true;
}

static bool is_spf_record(String text)
{
    return text.len >= 6 && str_equal_ignore_case(str_slice(text, 0, 6), S("v=spf1")) && // modern-c: allow ascii-text
           (text.len == 6 || text.data[6] == ' ');
}

static String hex_nibbles(Arena *arena, IpAddress ip, bool reversed)
{
    StringBuilder out = str_builder_create(arena, 64);
    for (size_t i = 0; i < 32; i++) {
        size_t nibble = reversed ? 31 - i : i;
        unsigned value = nibble % 2 == 0 ? ip.bytes[nibble / 2] >> 4 : ip.bytes[nibble / 2] & 0x0F;
        str_builder_append_format(&out, i == 0 ? "%x" : ".%x", value);
    }
    return str_builder_finish(&out);
}

static String dotted_ip(Arena *arena, IpAddress ip)
{
    return ip.family == IP_V4 ? str_format(arena, "%u.%u.%u.%u", ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3])
                              : hex_nibbles(arena, ip, false);
}

static String reverse_name(Arena *arena, IpAddress ip)
{
    return ip.family == IP_V4 ? str_format(arena, "%u.%u.%u.%u.in-addr.arpa", ip.bytes[3], ip.bytes[2], ip.bytes[1],
                                           ip.bytes[0])
                              : str_concat(arena, hex_nibbles(arena, ip, true), S(".ip6.arpa"));
}

static DnsType address_type(const Spf *spf)
{
    return spf->client.family == IP_V4 ? DNS_A : DNS_AAAA;
}

static bool is_client(const Spf *spf, DnsRecords records, unsigned prefix4, unsigned prefix6)
{
    for (size_t i = 0; i < records.count; i++) {
        IpAddress address;
        if (ip_parse(records.items[i].data, &address) &&
            ip_in_network(spf->client, address, address.family == IP_V4 ? prefix4 : prefix6)) {
            return true;
        }
    }
    return false;
}

// validated_names are the names the client's address points back to that
// point to it in turn, RFC 7208 5.5, the first 10 tried. Errors leave a name out.
static StringList validated_names(Spf *spf)
{
    StringList names = { 0 };
    DnsRecords pointers;
    if (lookup(spf, reverse_name(spf->arena, spf->client), DNS_PTR, &pointers) != LOOKUP_FOUND) {
        return names;
    }
    for (size_t i = 0; i < pointers.count && i < MAX_PTR_NAMES; i++) {
        String name = str_trim_suffix(pointers.items[i].data, S("."));
        DnsRecords addresses;
        if (lookup(spf, name, address_type(spf), &addresses) == LOOKUP_FOUND && is_client(spf, addresses, 32, 128)) {
            strlist_push(spf->arena, &names, name);
        }
    }
    return names;
}

// validated_name is the p macro, RFC 7208 7.3: domain itself if validated,
// else a validated name below it, else any, else "unknown".
static String validated_name(Spf *spf, String domain)
{
    StringList names = validated_names(spf);
    for (size_t i = 0; i < names.count; i++) {
        if (mail_domain_equal(names.items[i], domain)) {
            return names.items[i];
        }
    }
    for (size_t i = 0; i < names.count; i++) {
        if (mail_domain_is_within(names.items[i], domain)) {
            return names.items[i];
        }
    }
    return names.count > 0 ? names.items[0] : S("unknown");
}

static String macro_value(Spf *spf, String domain, char letter)
{
    switch (lower(letter)) {
    case 's':
        return spf->sender;
    case 'l':
        return spf->local_part;
    case 'o':
        return spf->sender_domain;
    case 'd':
        return domain;
    case 'i':
        return dotted_ip(spf->arena, spf->client);
    case 'p':
        return validated_name(spf, domain);
    case 'v':
        return spf->client.family == IP_V4 ? S("in-addr") : S("ip6");
    default:
        return spf->helo;
    }
}

// transform splits value at the delimiters, reverses the parts if asked,
// keeps the rightmost ones asked for and joins them with dots, RFC 7208 7.3.
static String transform(Arena *arena, String value, const MacroToken *token)
{
    String delimiters = token->delimiters.len > 0 ? token->delimiters : S(".");
    StringList parts = { 0 };
    size_t start = 0;
    size_t found = 0;
    for (size_t i = 0; i <= value.len; i++) {
        if (i == value.len || str_find_char(delimiters, value.data[i], &found)) {
            strlist_push(arena, &parts, str_slice(value, start, i));
            start = i + 1;
        }
    }
    for (size_t i = 0; token->reverse && i < parts.count / 2; i++) {
        String swap = parts.items[i];
        parts.items[i] = parts.items[parts.count - 1 - i];
        parts.items[parts.count - 1 - i] = swap;
    }
    if (token->digits > 0 && token->digits < parts.count) {
        parts.items += parts.count - token->digits;
        parts.count = token->digits;
    }
    return str_join(arena, parts, S("."));
}

// expand expands spec, a valid domain-spec, for domain. A name longer than
// 253 bytes loses labels from the left until it fits, RFC 7208 7.3.
static String expand(Spf *spf, String spec, String domain)
{
    StringBuilder out = str_builder_create(spf->arena, spec.len + 64);
    for (size_t at = 0; at < spec.len;) {
        MacroToken token;
        unused(next_token(spec, &at, &token));
        if (token.letter == 0) {
            str_builder_append(&out, token.literal);
            continue;
        }
        String value = transform(spf->arena, macro_value(spf, domain, token.letter), &token);
        bool escaped = token.letter >= 'A' && token.letter <= 'Z';
        str_builder_append(&out, escaped ? str_percent_encode(spf->arena, value, false) : value);
    }
    String name = str_builder_finish(&out);
    size_t dot = 0;
    while (str_trim_suffix(name, S(".")).len > MAX_DOMAIN_BYTES && str_find_char(name, '.', &dot)) {
        name = str_slice(name, dot + 1, name.len);
    }
    return name;
}

static String target(Spf *spf, const Directive *directive, String domain)
{
    return directive->domain_spec.len > 0 ? expand(spf, directive->domain_spec, domain) : domain;
}

// match_addresses says whether name has an address of the client's family
// within the directive's prefix of the client. Only a term's own lookup
// counts toward the void lookups.
static Match match_addresses(Spf *spf, String name, const Directive *directive, bool counts_as_void)
{
    DnsRecords records;
    switch (lookup(spf, name, address_type(spf), &records)) {
    case LOOKUP_FAILED:
        return MATCH_TEMPERROR;
    case LOOKUP_VOID:
        return !counts_as_void || void_lookup_allowed(spf) ? MATCH_NO : MATCH_PERMERROR;
    case LOOKUP_FOUND:
        break;
    }
    return is_client(spf, records, directive->prefix4, directive->prefix6) ? MATCH_YES : MATCH_NO;
}

static Match match_mx(Spf *spf, String name, const Directive *directive)
{
    DnsRecords exchanges;
    switch (lookup(spf, name, DNS_MX, &exchanges)) {
    case LOOKUP_FAILED:
        return MATCH_TEMPERROR;
    case LOOKUP_VOID:
        return void_lookup_allowed(spf) ? MATCH_NO : MATCH_PERMERROR;
    case LOOKUP_FOUND:
        break;
    }
    if (exchanges.count > MAX_MX_NAMES) {
        return MATCH_PERMERROR;
    }
    for (size_t i = 0; i < exchanges.count; i++) {
        String exchange = str_trim_suffix(exchanges.items[i].data, S("."));
        Match match = exchange.len > 0 ? match_addresses(spf, exchange, directive, false) : MATCH_NO;
        if (match != MATCH_NO) {
            return match;
        }
    }
    return MATCH_NO;
}

static Match match_ptr(Spf *spf, String name)
{
    StringList names = validated_names(spf);
    for (size_t i = 0; i < names.count; i++) {
        if (mail_domain_is_within(names.items[i], name)) {
            return MATCH_YES;
        }
    }
    return MATCH_NO;
}

static Match match_exists(Spf *spf, String name)
{
    DnsRecords records;
    switch (lookup(spf, name, DNS_A, &records)) {
    case LOOKUP_FAILED:
        return MATCH_TEMPERROR;
    case LOOKUP_VOID:
        return void_lookup_allowed(spf) ? MATCH_NO : MATCH_PERMERROR;
    case LOOKUP_FOUND:
        break;
    }
    return MATCH_YES;
}

static SpfResult check_host(Spf *spf, String domain);

static Match match_include(Spf *spf, String name)
{
    switch (check_host(spf, name)) {
    case SPF_PASS:
        return MATCH_YES;
    case SPF_FAIL:
    case SPF_SOFTFAIL:
    case SPF_NEUTRAL:
        return MATCH_NO;
    case SPF_TEMPERROR:
        return MATCH_TEMPERROR;
    case SPF_NONE:
    case SPF_PERMERROR:
        break;
    }
    return MATCH_PERMERROR;
}

static Match match(Spf *spf, const Directive *directive, String domain)
{
    switch (directive->mechanism) {
    case MECHANISM_ALL:
        return MATCH_YES;
    case MECHANISM_IP4:
    case MECHANISM_IP6:
        return ip_in_network(spf->client, directive->network,
                             directive->network.family == IP_V4 ? directive->prefix4 : directive->prefix6)
                   ? MATCH_YES
                   : MATCH_NO;
    case MECHANISM_INCLUDE:
    case MECHANISM_A:
    case MECHANISM_MX:
    case MECHANISM_PTR:
    case MECHANISM_EXISTS:
        break;
    }
    if (!dns_term_allowed(spf)) {
        return MATCH_PERMERROR;
    }
    String name = target(spf, directive, domain);
    switch (directive->mechanism) {
    case MECHANISM_INCLUDE:
        return match_include(spf, name);
    case MECHANISM_A:
        return match_addresses(spf, name, directive, true);
    case MECHANISM_MX:
        return match_mx(spf, name, directive);
    case MECHANISM_PTR:
        return match_ptr(spf, name);
    default:
        return match_exists(spf, name);
    }
}

// check_host is RFC 7208 4: the record's directives in order, the first
// that matches giving its qualifier, then redirect=, then neutral.
static SpfResult check_host(Spf *spf, String domain)
{
    if (!is_domain(domain)) {
        return SPF_NONE;
    }
    DnsRecords records;
    switch (lookup(spf, domain, DNS_TXT, &records)) {
    case LOOKUP_FAILED:
        return SPF_TEMPERROR;
    case LOOKUP_VOID:
        return SPF_NONE;
    case LOOKUP_FOUND:
        break;
    }
    String text = { 0 };
    size_t found = 0;
    for (size_t i = 0; i < records.count; i++) {
        if (is_spf_record(records.items[i].data)) {
            text = records.items[i].data;
            found++;
        }
    }
    if (found != 1) {
        return found == 0 ? SPF_NONE : SPF_PERMERROR;
    }
    Record record = { 0 };
    if (!parse_record(spf->arena, text, &record)) {
        return SPF_PERMERROR;
    }
    for (size_t i = 0; i < record.count; i++) {
        switch (match(spf, &record.directives[i], domain)) {
        case MATCH_YES:
            return record.directives[i].qualifier;
        case MATCH_TEMPERROR:
            return SPF_TEMPERROR;
        case MATCH_PERMERROR:
            return SPF_PERMERROR;
        case MATCH_NO:
            break;
        }
    }
    if (!record.has_redirect) {
        return SPF_NEUTRAL;
    }
    if (!dns_term_allowed(spf)) {
        return SPF_PERMERROR;
    }
    SpfResult result = check_host(spf, expand(spf, record.redirect, domain));
    return result == SPF_NONE ? SPF_PERMERROR : result;
}

// unmapped is an IPv4-mapped IPv6 address as the IPv4 address it carries,
// which SPF matches as IPv4.
static IpAddress unmapped(IpAddress ip)
{
    static const uint8_t MAPPED_PREFIX[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    IpAddress v4 = { .family = IP_V4 };
    for (size_t i = 0; i < 12; i++) {
        if (ip.family != IP_V6 || ip.bytes[i] != MAPPED_PREFIX[i]) {
            return ip;
        }
    }
    for (size_t i = 0; i < 4; i++) {
        v4.bytes[i] = ip.bytes[12 + i];
    }
    return v4;
}

SpfResult spf_check(DnsResolver *resolver, Arena *arena, IpAddress client, String sender, String helo)
{
    Spf spf = { .resolver = resolver, .arena = arena, .client = unmapped(client), .helo = helo };
    String local_part = S("");
    String domain = helo;
    size_t at = 0;
    if (str_find_last_char(sender, '@', &at)) {
        local_part = str_slice(sender, 0, at);
        domain = str_slice(sender, at + 1, sender.len);
    } else if (sender.len > 0) {
        domain = sender;
    }
    spf.local_part = local_part.len > 0 ? local_part : S("postmaster");
    spf.sender_domain = domain;
    spf.sender = str_format(arena, "%.*s@%.*s", (int)spf.local_part.len, spf.local_part.data, (int)domain.len, domain.data);
    return check_host(&spf, domain);
}

String spf_result_name(SpfResult result)
{
    static const char *const NAMES[] = {
        [SPF_NONE] = "none",         [SPF_NEUTRAL] = "neutral",     [SPF_PASS] = "pass",          [SPF_FAIL] = "fail",
        [SPF_SOFTFAIL] = "softfail", [SPF_TEMPERROR] = "temperror", [SPF_PERMERROR] = "permerror",
    };
    return S(NAMES[result]);
}
