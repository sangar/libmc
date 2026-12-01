#include "mail_domain.h"

bool mail_domain_equal(String a, String b)
{
    return str_equal_ignore_case(str_trim_suffix(a, S(".")), str_trim_suffix(b, S("."))); // modern-c: allow ascii-text
}

bool mail_domain_is_within(String name, String domain)
{
    name = str_trim_suffix(name, S("."));
    domain = str_trim_suffix(domain, S("."));
    return mail_domain_equal(name, domain) || (name.len > domain.len && name.data[name.len - domain.len - 1] == '.' &&
                                           mail_domain_equal(str_slice(name, name.len - domain.len, name.len), domain));
}
