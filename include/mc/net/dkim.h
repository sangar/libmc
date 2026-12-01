#pragma once

#include <stdint.h>

#include "mc/core/arena.h"
#include "mc/net/dns.h"
#include "mc/text/str.h"

// DkimResult is how one DKIM-Signature field verified, RFC 8601 2.7.1.
typedef enum DkimResult {
    DKIM_NONE,      // the message has no signature
    DKIM_PASS,
    DKIM_FAIL,      // the signature or the body hash does not match
    DKIM_NEUTRAL,   // an algorithm not supported, such as ed25519-sha256
    DKIM_TEMPERROR, // the key could not be looked up for now
    DKIM_PERMERROR, // a malformed signature, or no key, a revoked or short one
} DkimResult;

// DkimSignature is one signature and how it verified.
typedef struct DkimSignature {
    DkimResult result;
    String domain;   // d=
    String selector; // s=
    String header_b; // the first 8 characters of b=, which tell signatures apart, RFC 6008
} DkimSignature;

typedef struct DkimSignatures {
    DkimSignature *items;
    size_t count;
} DkimSignatures;

// dkim_verify verifies the DKIM-Signature fields of content, a message as
// the client sent it, RFC 6376 6: rsa-sha256 signatures by keys of 1024
// bits or more (RFC 8301), looked up through resolver. A signature whose x=
// is before now, in Unix seconds, has expired. Only the first 8 signatures
// are verified. Everything is in arena.
DkimSignatures dkim_verify(DnsResolver *resolver, Arena *arena, String content, int64_t now);
String dkim_result_name(DkimResult result);
