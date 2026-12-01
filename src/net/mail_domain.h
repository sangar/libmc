#pragma once

#include "mc/text/str.h"

// mail_domain_equal says whether two domain names are the same: in any ASCII
// case, RFC 4343, a final dot aside.
bool mail_domain_equal(String a, String b);
// mail_domain_is_within says whether name is domain or a name below it.
bool mail_domain_is_within(String name, String domain);
