#pragma once

#include "mc/core/arena.h"
#include "mc/encoding/mail.h"
#include "mc/net/dkim.h"
#include "mc/net/dns.h"
#include "mc/net/spf.h"

// DmarcResult is what RFC 9989 makes of a message, RFC 8601 2.7.
typedef enum DmarcResult {
    DMARC_NONE,      // no policy record, or no single From domain to look one up for
    DMARC_PASS,      // an SPF or DKIM pass is aligned with the From domain
    DMARC_FAIL,      // none is
    DMARC_TEMPERROR, // a lookup failed for now, so the policy cannot be applied
} DmarcResult;

// DmarcPolicy is what the From domain asks of mail that fails.
typedef enum DmarcPolicy { DMARC_POLICY_NONE, DMARC_POLICY_QUARANTINE, DMARC_POLICY_REJECT } DmarcPolicy;

typedef struct Dmarc {
    DmarcResult result;
    String domain; // the From domain, empty when there is not exactly one
    // policy is the one that applies to the From domain: p= for the domain
    // itself, sp= or np= for one below the record, one level lower when the
    // domain is testing it (t=y).
    DmarcPolicy policy;
} Dmarc;

// dmarc_check checks mail's From domain with DMARC, RFC 9989: whether an SPF
// pass for spf_domain or a DKIM pass among dkim is aligned with it, as its
// policy record asks, found with the DNS tree walk of 4.10 through resolver.
Dmarc dmarc_check(DnsResolver *resolver, Arena *arena, const ParsedMail *mail, SpfResult spf, String spf_domain,
                  DkimSignatures dkim);
String dmarc_result_name(DmarcResult result);
