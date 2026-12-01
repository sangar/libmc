#pragma once

#include "mc/core/arena.h"
#include "mc/net/dns.h"
#include "mc/net/ip.h"
#include "mc/text/str.h"

// SpfResult is what check_host() of RFC 7208 4 returns.
typedef enum SpfResult {
    SPF_NONE,
    SPF_NEUTRAL,
    SPF_PASS,
    SPF_FAIL,
    SPF_SOFTFAIL,
    SPF_TEMPERROR,
    SPF_PERMERROR,
} SpfResult;

// spf_check says whether client may send mail from sender's domain, by the
// record that domain publishes (RFC 7208). sender is MAIL FROM's path; an
// empty one, as a bounce has, checks postmaster at helo instead (2.4). It
// looks up through resolver, into arena, and follows at most 10 terms that
// need DNS (4.6.4). It does not expand explanations (exp=).
SpfResult spf_check(DnsResolver *resolver, Arena *arena, IpAddress client, String sender, String helo);
// spf_result_name is result as Authentication-Results names it, RFC 8601 2.7.2.
String spf_result_name(SpfResult result);
