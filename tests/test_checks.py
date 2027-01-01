from datetime import datetime, timedelta, timezone

import httpx
import pytest

from conftest import FakeResolver
from scorecard.checks import dns_domain, exposure, mail, tls, web
from scorecard.models import Finding
from scorecard.net import DnsError, InvalidDomain, normalize_domain
from scorecard.scoring import remediation_plan, score


# ---------- domain input ----------

@pytest.mark.parametrize("raw,expected", [
    ("https://www.Example.ca/contact?x=1", "example.ca"),
    ("example.com.", "example.com"),
    ("shop.example.co.uk:8443", "shop.example.co.uk"),
    ("bücher.de", "xn--bcher-kva.de"),
])
def test_normalize(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "10.0.0.1", "printer.local", "nas.lan", "a..b", "-bad.com", "x" * 300 + ".com", "foo"])
def test_normalize_rejects(raw):
    with pytest.raises(InvalidDomain):
        normalize_domain(raw)


# ---------- SPF ----------

def test_spf_parse_does_not_count_all_as_lookup():
    p = mail.parse_spf("v=spf1 include:_spf.google.com ip4:1.2.3.4 -all")
    assert p == {"all": "-", "includes": ["_spf.google.com"], "redirect": None, "lookups": 1}


def test_spf_pass_and_lookup_recursion():
    r = FakeResolver({("ex.ca", "TXT"): ["v=spf1 include:a.net mx -all"],
                      ("a.net", "TXT"): ["v=spf1 include:b.net a -all"],
                      ("b.net", "TXT"): ["v=spf1 ip4:1.1.1.1 ~all"]})
    f = mail.check_spf(r, "ex.ca", True)
    assert f.status == "pass" and f.data["lookups"] == 4


def test_spf_plus_all_is_critical():
    f = mail.check_spf(FakeResolver({("ex.ca", "TXT"): ["v=spf1 +all"]}), "ex.ca", True)
    assert f.status == "fail" and f.severity == "critical"


def test_spf_too_many_lookups():
    recs = {("ex.ca", "TXT"): ["v=spf1 " + " ".join(f"include:i{i}.net" for i in range(11)) + " -all"]}
    f = mail.check_spf(FakeResolver(recs), "ex.ca", True)
    assert f.status == "fail" and "limit is 10" in f.detail


def test_spf_duplicate_records():
    f = mail.check_spf(FakeResolver({("ex.ca", "TXT"): ["v=spf1 -all", "v=spf1 mx -all"]}), "ex.ca", True)
    assert f.status == "fail"


class TxtFailsResolver(FakeResolver):
    """Answers like FakeResolver, but TXT lookups for the given names fail (SERVFAIL / timeout)."""

    def __init__(self, records, failing):
        super().__init__(records)
        self.failing = {n.lower() for n in failing}

    def query(self, name, rtype):
        if rtype == "TXT" and name.lower() in self.failing:
            raise DnsError(f"DNS server failure for {name} TXT (SERVFAIL); couldn't check")
        return super().query(name, rtype)


def test_spf_lookup_count_reports_failed_include():
    r = TxtFailsResolver({("ex.ca", "TXT"): ["v=spf1 include:a.net include:b.net -all"],
                          ("a.net", "TXT"): ["v=spf1 ip4:1.1.1.1 -all"]}, ["b.net"])
    failed = []
    assert mail.count_spf_lookups(r, "ex.ca", failed=failed) == 2
    assert failed == ["b.net"]


def test_spf_failed_include_is_error_not_pass():
    r = TxtFailsResolver({("ex.ca", "TXT"): ["v=spf1 include:a.net include:big.net -all"],
                          ("a.net", "TXT"): ["v=spf1 ip4:1.1.1.1 -all"]}, ["big.net"])
    f = mail.check_spf(r, "ex.ca", True)
    assert f.status == "error"
    assert "big.net" in f.detail and "at least 2" in f.detail
    assert f.data["unresolved"] == ["big.net"]


def test_spf_failed_include_still_fails_when_over_limit():
    # Already more than 10 without the failed include, so the record is broken either way.
    incs = " ".join(f"include:i{i}.net" for i in range(11))
    r = TxtFailsResolver({("ex.ca", "TXT"): [f"v=spf1 {incs} include:down.net -all"]}, ["down.net"])
    f = mail.check_spf(r, "ex.ca", True)
    assert f.status == "fail" and "limit is 10" in f.detail


def test_spf_failed_include_keeps_plus_all_critical():
    r = TxtFailsResolver({("ex.ca", "TXT"): ["v=spf1 include:down.net +all"]}, ["down.net"])
    f = mail.check_spf(r, "ex.ca", True)
    assert f.status == "fail" and f.severity == "critical"


def test_spf_failed_include_keeps_weak_all_warning():
    r = TxtFailsResolver({("ex.ca", "TXT"): ["v=spf1 include:down.net ?all"]}, ["down.net"])
    assert mail.check_spf(r, "ex.ca", True).status == "warn"


def test_spf_all_includes_answer_still_passes():
    r = TxtFailsResolver({("ex.ca", "TXT"): ["v=spf1 include:a.net -all"],
                          ("a.net", "TXT"): ["v=spf1 ip4:1.1.1.1 -all"]}, [])
    f = mail.check_spf(r, "ex.ca", True)
    assert f.status == "pass" and "unresolved" not in f.data


# ---------- DMARC ----------

@pytest.mark.parametrize("rec,status", [
    ("v=DMARC1; p=reject; rua=mailto:d@ex.ca", "pass"),
    ("v=DMARC1; p=quarantine; pct=50", "warn"),
    ("v=DMARC1; p=none", "warn"),
    ("v=DMARC1; p=bogus", "fail"),
])
def test_dmarc(rec, status):
    f = mail.check_dmarc(FakeResolver({("_dmarc.ex.ca", "TXT"): [rec]}), "ex.ca")
    assert f[0].status == status


def test_dmarc_missing():
    f = mail.check_dmarc(FakeResolver({}), "ex.ca")
    assert f[0].status == "fail" and len(f) == 1


def test_mail_run_no_mx_skips_dkim():
    ids = [f.id for f in mail.run(FakeResolver({}), "ex.ca")]
    assert "dkim" not in ids and "spf" in ids


class MxFailsResolver(FakeResolver):
    """Answers like FakeResolver, but the MX lookup fails (SERVFAIL / timeout)."""

    def query(self, name, rtype):
        if rtype == "MX":
            raise DnsError(f"DNS server failure for {name} MX (SERVFAIL); couldn't check")
        return super().query(name, rtype)


def test_mail_run_mx_error_is_error_not_no_mx():
    fs = {f.id: f for f in mail.run(MxFailsResolver({}), "ex.ca")}
    assert fs["mx"].status == "error"
    assert "No MX records" not in fs["mx"].detail
    assert "SERVFAIL" in fs["mx"].detail


def test_mail_run_mx_error_still_runs_mail_checks():
    ids = [f.id for f in mail.run(MxFailsResolver({}), "ex.ca")]
    assert {"dkim", "mta_sts", "tls_rpt"} <= set(ids)


def test_mail_run_mx_error_keeps_missing_spf_a_fail():
    # With no MX, a missing SPF is only a warning; an MX lookup failure must not soften it.
    fs = {f.id: f for f in mail.run(MxFailsResolver({}), "ex.ca")}
    assert fs["spf"].status == "fail"
    assert "no MX" not in fs["spf"].detail


def test_mail_run_mx_error_does_not_raise_the_grade():
    # Same domain (mail set up, no SPF, no MTA-STS); the MX lookup failing must not score better.
    recs = {("ex.ca", "MX"): ["10 mx.ex.ca."]}
    answered = score(mail.run(FakeResolver(recs), "ex.ca"))
    failed = score(mail.run(MxFailsResolver(recs), "ex.ca"))
    assert failed["score"] <= answered["score"]


def test_dkim_found():
    r = FakeResolver({("selector1._domainkey.ex.ca", "CNAME"): ["selector1-ex-ca._domainkey.ex.onmicrosoft.com."]})
    assert mail.check_dkim(r, "ex.ca").status == "pass"


class AllFailsResolver(FakeResolver):
    """Every lookup fails (SERVFAIL / timeout)."""

    def query(self, name, rtype):
        raise DnsError(f"DNS server failure for {name} {rtype} (SERVFAIL); couldn't check")


def test_dkim_all_lookups_failed_is_error_not_not_found():
    f = mail.check_dkim(AllFailsResolver({}), "ex.ca")
    assert f.status == "error"
    assert "Couldn't check DKIM" in f.detail and "No DKIM key found" not in f.detail
    assert f.data["selectors"] == [] and len(f.data["unresolved"]) == len(mail.DKIM_SELECTORS)


def test_dkim_some_lookups_failed_says_list_may_be_incomplete():
    r = TxtFailsResolver({}, ["google._domainkey.ex.ca", "selector1._domainkey.ex.ca"])
    f = mail.check_dkim(r, "ex.ca")
    assert f.status == "info"
    assert "No DKIM key found" in f.detail and "failed for 2 of" in f.detail
    assert f.data["unresolved"] == ["google", "selector1"]


def test_dkim_found_despite_other_failed_selectors_still_passes():
    r = TxtFailsResolver({("s1-ionos._domainkey.ex.ca", "CNAME"): ["s1.dkim.ionos.com."]},
                         ["google._domainkey.ex.ca"])
    f = mail.check_dkim(r, "ex.ca")
    assert f.status == "pass" and f.data["selectors"] == ["s1-ionos"]


def test_dkim_nothing_found_and_all_answered_is_unchanged():
    f = mail.check_dkim(FakeResolver({}), "ex.ca")
    assert f.status == "info" and "unresolved" not in f.data
    assert "may be incomplete" not in f.detail


def test_dkim_failed_lookups_never_change_the_score():
    # error and info are both unscored, so a failed DKIM lookup can't raise or lower the grade.
    recs = {("ex.ca", "MX"): ["10 mx.ex.ca."], ("ex.ca", "TXT"): ["v=spf1 mx -all"]}
    answered = score(mail.run(FakeResolver(recs), "ex.ca"))

    class DkimFails(FakeResolver):
        def query(self, name, rtype):
            if "._domainkey." in name:
                raise DnsError("SERVFAIL")
            return super().query(name, rtype)

    failed = score(mail.run(DkimFails(recs), "ex.ca"))
    assert failed["score"] == answered["score"]


# ---------- DNS / RDAP ----------

def test_rdap_expiry():
    now = datetime(2026, 11, 25, tzinfo=timezone.utc)
    body = {"events": [{"eventAction": "expiration", "eventDate": "2026-12-10T00:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "IONOS SE"]]]}]}
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=body)))
    f = dns_domain.check_expiry("ex.ca", client, now=now)
    assert f.status == "fail" and "IONOS" in f.detail


def test_ns_and_caa():
    r = FakeResolver({("ex.ca", "NS"): ["ns1.x.", "ns2.x."], ("ex.ca", "CAA"): ['0 issue "letsencrypt.org"']})
    assert dns_domain.check_ns(r, "ex.ca").status == "pass"
    assert dns_domain.check_caa(r, "ex.ca").status == "pass"
    assert dns_domain.check_dnssec(r, "ex.ca").status == "warn"


# ---------- TLS assessment ----------

def _cert(days, self_signed=False):
    now = datetime.now(timezone.utc)
    return {"subject": "ex.ca", "issuer": "R11", "not_after": now + timedelta(days=days),
            "not_before": now - timedelta(days=30), "sans": ["ex.ca"], "self_signed": self_signed}


def test_tls_assess():
    assert tls.assess("ex.ca", {"ok": True, "version": "TLSv1.3", "cert": _cert(60), "error": None}).status == "pass"
    assert tls.assess("ex.ca", {"ok": True, "version": "TLSv1.3", "cert": _cert(10), "error": None}).status == "warn"
    exp = tls.assess("ex.ca", {"ok": False, "version": "TLSv1.2", "cert": _cert(-3), "error": "certificate has expired"})
    assert exp.status == "fail" and exp.severity == "critical"
    none = tls.assess("www.ex.ca", {"ok": False, "version": None, "cert": None, "error": "refused"})
    assert none.status == "warn" and none.id == "tls_www"


# ---------- Web ----------

def _site(req: httpx.Request):
    if req.url.scheme == "http":
        return httpx.Response(301, headers={"location": f"https://{req.url.host}/"})
    if req.url.path == "/.well-known/security.txt":
        return httpx.Response(200, text="Contact: mailto:sec@ex.ca\nExpires: 2099-01-01T00:00:00Z")
    return httpx.Response(200, headers={"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff",
                                        "server": "Apache/2.4.41 (Ubuntu)"}, text="<html></html>")


def test_web_run():
    client = httpx.Client(transport=httpx.MockTransport(_site))
    out = {f.id: f for f in web.run("ex.ca", {"ex.ca": True}, client)}
    assert out["https_redirect"].status == "pass"
    assert out["hsts"].status == "pass"
    assert out["csp"].status == "warn"
    assert out["version_leak"].status == "warn"
    assert out["security_txt"].status == "pass"


def test_web_never_follows_off_domain():
    seen = []

    def handler(req):
        seen.append(req.url.host)
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
    client = httpx.Client(transport=httpx.MockTransport(handler))
    web.run("ex.ca", {"ex.ca": True}, client)
    assert "169.254.169.254" not in seen


# ---------- Exposure ----------

def test_ct_parse_and_risky():
    entries = [{"name_value": "ex.ca\nwww.ex.ca"}, {"name_value": "*.dev.ex.ca"}, {"name_value": "vpn.ex.ca"},
               {"name_value": "shop.ex.ca"}, {"name_value": "evil.com"}, {"name_value": "devices.ex.ca"}]
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=entries)))
    f = exposure.check_ct("ex.ca", client)
    assert f.status == "warn"
    assert set(f.data["risky"]) == {"dev.ex.ca", "vpn.ex.ca"}
    assert "evil.com" not in f.data["subdomains"]


# ---------- Scoring ----------

def test_scoring_and_cap():
    fs = [Finding("a", "email", "A", "pass", weight=3), Finding("b", "email", "B", "fail", weight=1),
          Finding("c", "web", "C", "pass", weight=2)]
    s = score(fs)
    assert s["categories"]["email"]["score"] == 75 and s["categories"]["web"]["score"] == 100
    assert s["categories"]["dns"]["score"] is None
    fs.append(Finding("d", "web", "Expired", "fail", severity="critical", weight=1, owner_fix="renew"))
    s2 = score(fs)
    assert s2["score"] <= 69 and s2["capped_by"] == ["d"]
    assert remediation_plan(fs)[0]["id"] == "d"


# ---------- fixes from the first live scan ----------

def test_rdap_follows_redirect():
    def h(req):
        if req.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://rdap.registry.test/domain/ex.ca"})
        return httpx.Response(200, json={"events": [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}]})
    f = dns_domain.check_expiry("ex.ca", httpx.Client(transport=httpx.MockTransport(h)))
    assert f.status == "pass"


def test_ct_falls_back_to_certspotter(monkeypatch):
    monkeypatch.setattr(exposure.time, "sleep", lambda s: None)
    def h(req):
        if req.url.host == "crt.sh":
            return httpx.Response(503)
        return httpx.Response(200, json=[{"dns_names": ["ex.ca", "admin.ex.ca"]}])
    f = exposure.check_ct("ex.ca", httpx.Client(transport=httpx.MockTransport(h)))
    assert f.status == "warn" and f.data["risky"] == ["admin.ex.ca"]


def test_ionos_dkim_selector():
    r = FakeResolver({("s1-ionos._domainkey.ex.ca", "CNAME"): ["s1.dkim.ionos.com."]})
    assert mail.check_dkim(r, "ex.ca").status == "pass"


# ---------- IIS / classic ASP.NET (NemesIIS, CVE-2026-142748) ----------

def _resp(headers=None, text="<html></html>", url="https://ex.ca/"):
    return httpx.Response(200, headers={"content-type": "text/html", **(headers or {})}, text=text,
                          request=httpx.Request("GET", url))


def test_iis_classic_aspnet_warns_high():
    r = _resp({"server": "Microsoft-IIS/10.0", "x-aspnet-version": "4.0.30319"},
              '<form action="./default.aspx"><input name="__VIEWSTATE" value="x"></form>')
    f = web.stack_finding(r)
    assert (f.status, f.severity, f.weight) == ("warn", "high", 2)
    assert "CVE-2026-142748" in f.detail and "restart" in f.tech_fix.lower()
    assert ".aspx pages" in f.data["classic"]


def test_classic_aspnet_behind_cdn_still_detected():
    r = httpx.Response(200, headers=[("content-type", "text/html"), ("server", "cloudflare"),
                                     ("set-cookie", "ASP.NET_SessionId=abc; path=/; HttpOnly")],
                       text="<html></html>", request=httpx.Request("GET", "https://ex.ca/"))
    f = web.stack_finding(r)
    assert f.status == "warn" and f.severity == "high"


def test_iis_only_warns_medium():
    f = web.stack_finding(_resp({"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"}))
    assert (f.status, f.severity, f.weight) == ("warn", "medium", 1)


def test_aspnet_core_and_other_stacks_are_not_scored():
    core = web.stack_finding(_resp({"server": "Kestrel"}))
    assert core.status == "info" and core.weight == 0 and "not affected" in core.detail
    other = web.stack_finding(_resp({"server": "nginx"}, '<a href="/about.php">x</a>'))
    assert other.status == "info" and other.weight == 0 and "Not proof" in other.detail


def test_web_run_includes_iis_finding():
    client = httpx.Client(transport=httpx.MockTransport(_site))
    ids = [f.id for f in web.run("ex.ca", {"ex.ca": True}, client)]
    assert "iis_aspnet" in ids


def test_ct_flags_microsoft_portals():
    entries = [{"name_value": "owa.ex.ca"}, {"name_value": "rdweb.ex.ca"}, {"name_value": "dev.ex.ca"},
               {"name_value": "mail.ex.ca"}]
    f = exposure.check_ct("ex.ca", httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=entries))))
    assert set(f.data["ms_portals"]) == {"owa.ex.ca", "rdweb.ex.ca"}
    assert "NemesIIS" in f.detail and "mail.ex.ca" not in f.data["risky"]


# ---------- CAA inheritance (RFC 8659 section 3) ----------

class CaaFailsAt(FakeResolver):
    def __init__(self, records, fail_name):
        super().__init__(records)
        self.fail_name = fail_name
        self.asked = []

    def query(self, name, rtype):
        self.asked.append((name, rtype))
        if rtype == "CAA" and name == self.fail_name:
            raise DnsError(f"DNS timeout for {name} {rtype}")
        return super().query(name, rtype)


def test_caa_lookup_names_climb_to_registrable_parent():
    assert dns_domain.caa_lookup_names("shop.ex.ca") == ["shop.ex.ca", "ex.ca"]
    assert dns_domain.caa_lookup_names("a.b.ex.co.uk") == ["a.b.ex.co.uk", "b.ex.co.uk", "ex.co.uk", "co.uk"]
    assert dns_domain.caa_lookup_names("ex.ca") == ["ex.ca"]


def test_caa_subdomain_inherits_parent_records():
    r = FakeResolver({("ex.ca", "CAA"): ['0 issue "letsencrypt.org"']})
    f = dns_domain.check_caa(r, "shop.ex.ca")
    assert f.status == "pass"
    assert "set on ex.ca" in f.detail and "letsencrypt.org" in f.detail
    assert f.data == {"caa": ['0 issue "letsencrypt.org"'], "caa_from": "ex.ca"}
    assert f.owner_fix == "" and f.tech_fix == ""


def test_caa_own_records_win_over_parent():
    r = FakeResolver({("shop.ex.ca", "CAA"): ['0 issue "pki.goog"'],
                      ("ex.ca", "CAA"): ['0 issue "letsencrypt.org"']})
    f = dns_domain.check_caa(r, "shop.ex.ca")
    assert f.status == "pass" and "pki.goog" in f.detail and "letsencrypt" not in f.detail
    assert "caa_from" not in f.data


def test_caa_apex_pass_detail_unchanged():
    r = FakeResolver({("ex.ca", "CAA"): ['0 issue "letsencrypt.org"']})
    f = dns_domain.check_caa(r, "ex.ca")
    assert f.detail == 'CAA: 0 issue "letsencrypt.org"' and f.data == {"caa": ['0 issue "letsencrypt.org"']}


def test_caa_none_anywhere_still_warns_and_never_asks_tld():
    r = CaaFailsAt({}, fail_name=None)
    f = dns_domain.check_caa(r, "shop.ex.ca")
    assert f.status == "warn" and "No CAA records" in f.detail
    assert [n for n, t in r.asked if t == "CAA"] == ["shop.ex.ca", "ex.ca"]


def test_caa_parent_lookup_failure_is_error_not_missing():
    r = CaaFailsAt({}, fail_name="ex.ca")
    f = dns_domain.check_caa(r, "shop.ex.ca")
    assert f.status == "error" and "ex.ca" in f.detail


def test_caa_found_on_name_does_not_query_parent():
    r = CaaFailsAt({("shop.ex.ca", "CAA"): ['0 issue "letsencrypt.org"']}, fail_name="ex.ca")
    assert dns_domain.check_caa(r, "shop.ex.ca").status == "pass"


# ---------- DNSSEC is per zone: a subdomain is checked at its zone apex ----------

class FailsOn(FakeResolver):
    def __init__(self, records, fail=None):
        super().__init__(records)
        self.fail = fail
        self.asked = []

    def query(self, name, rtype):
        self.asked.append((name, rtype))
        if (name, rtype) == self.fail:
            raise DnsError(f"DNS timeout for {name} {rtype}")
        return super().query(name, rtype)


SOA = "ns1.ex.ca. hostmaster.ex.ca. 1 7200 3600 1209600 300"
DS = "2371 13 2 AABBCCDD"


def test_zone_apex_is_nearest_name_with_soa():
    r = FakeResolver({("ex.ca", "SOA"): [SOA]})
    assert dns_domain.zone_apex(r, "shop.ex.ca") == "ex.ca"
    assert dns_domain.zone_apex(r, "ex.ca") == "ex.ca"
    assert dns_domain.zone_apex(FakeResolver({}), "shop.ex.ca") is None


def test_zone_apex_skips_a_cname_whose_target_has_soa():
    r = FakeResolver({("shop.ex.ca", "SOA"): [SOA], ("shop.ex.ca", "CNAME"): ["other.net."],
                      ("ex.ca", "SOA"): [SOA]})
    assert dns_domain.zone_apex(r, "shop.ex.ca") == "ex.ca"


def test_dnssec_subdomain_passes_when_its_zone_is_signed():
    r = FakeResolver({("ex.ca", "SOA"): [SOA], ("ex.ca", "DS"): [DS]})
    f = dns_domain.check_dnssec(r, "shop.ex.ca")
    assert f.status == "pass" and "ex.ca zone" in f.detail
    assert f.data == {"zone": "ex.ca"} and f.owner_fix == ""


def test_dnssec_subdomain_warns_naming_the_unsigned_zone():
    r = FakeResolver({("ex.ca", "SOA"): [SOA]})
    f = dns_domain.check_dnssec(r, "shop.ex.ca")
    assert f.status == "warn" and "No DS record for ex.ca" in f.detail


def test_dnssec_delegated_subzone_is_judged_on_its_own_ds():
    # shop.ex.ca is its own zone (has SOA) and is unsigned, even though ex.ca is signed.
    r = FakeResolver({("shop.ex.ca", "SOA"): [SOA], ("ex.ca", "SOA"): [SOA], ("ex.ca", "DS"): [DS]})
    f = dns_domain.check_dnssec(r, "shop.ex.ca")
    assert f.status == "warn" and f.detail == "No DS record — DNSSEC is not enabled."


def test_dnssec_apex_results_are_unchanged():
    signed = FakeResolver({("ex.ca", "SOA"): [SOA], ("ex.ca", "DS"): [DS]})
    f = dns_domain.check_dnssec(signed, "ex.ca")
    assert f.status == "pass" and f.detail == "DS record published at the parent zone." and f.data == {}
    f = dns_domain.check_dnssec(FakeResolver({("ex.ca", "SOA"): [SOA]}), "ex.ca")
    assert f.status == "warn" and f.detail == "No DS record — DNSSEC is not enabled."


def test_dnssec_no_soa_found_falls_back_to_the_name():
    r = FailsOn({("shop.ex.ca", "DS"): [DS]})
    assert dns_domain.check_dnssec(r, "shop.ex.ca").status == "pass"
    assert ("shop.ex.ca", "DS") in r.asked


def test_dnssec_failed_soa_lookup_is_error_not_unsigned():
    r = FailsOn({("ex.ca", "SOA"): [SOA], ("ex.ca", "DS"): [DS]}, fail=("ex.ca", "SOA"))
    f = dns_domain.check_dnssec(r, "shop.ex.ca")
    assert f.status == "error" and "ex.ca" in f.detail


# ---------- DMARC: a subdomain with no record uses its parent's policy ----------

def test_dmarc_lookup_names():
    assert mail.dmarc_lookup_names("a.shop.ex.ca") == ["a.shop.ex.ca", "shop.ex.ca", "ex.ca"]
    assert mail.dmarc_lookup_names("ex.ca") == ["ex.ca"]


def test_dmarc_subdomain_uses_parent_p():
    r = FakeResolver({("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@ex.ca"]})
    f, rua = mail.check_dmarc(r, "shop.ex.ca")
    assert f.status == "pass" and rua.status == "pass"
    assert f.data["dmarc_from"] == "ex.ca" and f.data["policy_tag"] == "p"
    assert "_dmarc.ex.ca" in f.detail and "shop.ex.ca" in f.detail


def test_dmarc_subdomain_uses_parent_sp_over_p():
    r = FakeResolver({("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject; sp=none; rua=mailto:d@ex.ca"]})
    f = mail.check_dmarc(r, "shop.ex.ca")[0]
    assert f.status == "warn" and f.data["policy"] == "none" and f.data["policy_tag"] == "sp"
    assert "sp=none" in f.detail and "_dmarc.ex.ca" in f.tech_fix


def test_dmarc_apex_ignores_sp():
    r = FakeResolver({("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
    f = mail.check_dmarc(r, "ex.ca")[0]
    assert f.status == "pass" and "dmarc_from" not in f.data


def test_dmarc_subdomain_own_record_wins():
    r = FakeResolver({("_dmarc.shop.ex.ca", "TXT"): ["v=DMARC1; p=none"],
                      ("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject"]})
    f = mail.check_dmarc(r, "shop.ex.ca")[0]
    assert f.status == "warn" and "dmarc_from" not in f.data


def test_dmarc_nearest_parent_wins():
    r = FakeResolver({("_dmarc.shop.ex.ca", "TXT"): ["v=DMARC1; p=quarantine"],
                      ("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=none"]})
    f = mail.check_dmarc(r, "a.shop.ex.ca")[0]
    assert f.status == "pass" and f.data["dmarc_from"] == "shop.ex.ca"


def test_dmarc_non_dmarc_txt_is_not_a_record():
    r = FakeResolver({("_dmarc.shop.ex.ca", "TXT"): ["some-verification=abc"],
                      ("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject"]})
    f = mail.check_dmarc(r, "shop.ex.ca")[0]
    assert f.status == "pass" and f.data["dmarc_from"] == "ex.ca"


def test_dmarc_subdomain_no_record_anywhere_fails():
    r = FailsOn({})
    f = mail.check_dmarc(r, "shop.ex.ca")
    assert f[0].status == "fail" and len(f) == 1
    assert ("_dmarc.ex.ca", "TXT") in r.asked and not any(n == "_dmarc.ca" for n, _ in r.asked)


def test_dmarc_parent_lookup_failure_is_error():
    r = FailsOn({}, fail=("_dmarc.ex.ca", "TXT"))
    f = mail.check_dmarc(r, "shop.ex.ca")
    assert f[0].status == "error" and len(f) == 1


def test_dmarc_parent_multiple_records_fails():
    r = FakeResolver({("_dmarc.ex.ca", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]})
    f = mail.check_dmarc(r, "shop.ex.ca")[0]
    assert f.status == "fail" and "_dmarc.ex.ca" in f.tech_fix


# ---------- security.txt follows RFC 9116: plain text, Contact, one valid Expires ----------

NOW = datetime(2027, 1, 1, tzinfo=timezone.utc)


def _sectxt(text, ctype="text/plain; charset=utf-8", status=200):
    def handler(req):
        return httpx.Response(status, headers={"content-type": ctype}, content=text.encode())
    return httpx.Client(transport=httpx.MockTransport(handler))


def _st(text, **kw):
    return web.check_security_txt(_sectxt(text, **kw), "ex.ca", {"ex.ca"}, now=NOW)


def test_security_txt_valid_passes():
    f = _st("Contact: mailto:sec@ex.ca\nExpires: 2027-11-26T12:00:00Z\n")
    assert f.status == "pass" and "2027-11-26" in f.detail
    assert f.data["contact"] == ["mailto:sec@ex.ca"]


def test_security_txt_field_names_case_insensitive_and_comments():
    f = _st("# our policy\ncontact: https://ex.ca/report\nEXPIRES: 2027-06-01T00:00:00+00:00\n")
    assert f.status == "pass"


def test_security_txt_pgp_signed_passes():
    f = _st("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nContact: mailto:sec@ex.ca\n"
            "Expires: 2027-11-26T12:00:00Z\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n")
    assert f.status == "pass"


def test_security_txt_expired_warns():
    f = _st("Contact: mailto:sec@ex.ca\nExpires: 2026-12-31T23:59:59Z\n")
    assert f.status == "warn" and "expired on 2026-12-31" in f.detail


def test_security_txt_missing_expires_warns():
    f = _st("Contact: mailto:sec@ex.ca\n")
    assert f.status == "warn" and "Expires" in f.detail


def test_security_txt_bad_or_duplicate_expires_warns():
    assert _st("Contact: mailto:a@ex.ca\nExpires: next year\n").status == "warn"
    assert _st("Contact: mailto:a@ex.ca\nExpires: 2027-06-01T00:00:00Z\nExpires: 2027-07-01T00:00:00Z\n").status == "warn"


def test_security_txt_html_page_is_not_security_txt():
    # A site that answers every path with its homepage, which mentions "Contact:".
    f = _st("<html><body>Contact: hello@ex.ca Expires: 2027-11-26T12:00:00Z</body></html>", ctype="text/html")
    assert f.status == "warn" and "text/html" in f.detail


def test_security_txt_contact_must_start_a_line():
    f = _st("Please Contact: nobody\nExpires: 2027-11-26T12:00:00Z\n")
    assert f.status == "warn" and "no Contact" in f.detail


def test_security_txt_404_warns():
    f = _st('{"detail":"Not Found"}', ctype="application/json", status=404)
    assert f.status == "warn" and "No /.well-known/security.txt" in f.detail
