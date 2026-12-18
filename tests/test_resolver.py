"""Resolver must tell "no record" apart from "the DNS server failed".

A tiny DNS server on 127.0.0.1 answers each query with a fixed response code, so these tests
exercise dnspython's real handling of SERVFAIL / REFUSED / NXDOMAIN without the internet.
"""
import socket
import threading

import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from scorecard.checks import dns_domain, mail
from scorecard.models import ERROR, PASS, WARN
from scorecard.net import DnsError, Resolver


class FixedDnsServer:
    """Answers every query with `rcode`; with NOERROR it returns `records[(name, type)]` if present."""

    def __init__(self, rcode, records=None):
        self.rcode, self.records = rcode, records or {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.queries = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            self.queries += 1
            q = dns.message.from_wire(data)
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA
            r.set_rcode(self.rcode)
            qq = q.question[0]
            key = (qq.name.to_text().rstrip(".").lower(), dns.rdatatype.to_text(qq.rdtype))
            if self.rcode == dns.rcode.NOERROR and key in self.records:
                r.answer.append(dns.rrset.from_text(qq.name, 300, "IN", key[1], *self.records[key]))
            self.sock.sendto(r.to_wire(), addr)

    def resolver(self):
        res = Resolver(nameservers=["127.0.0.1"], timeout=2.0)
        res._r.port = self.port
        return res

    def close(self):
        self.sock.close()


@pytest.fixture
def server():
    made = []

    def make(rcode, records=None):
        s = FixedDnsServer(rcode, records)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


DS = "2371 13 2 261018F593B8F5DB022A02DF61CFD653CB7089DC426ED93FFC72B53CA4D5F8F9"


def test_record_found(server):
    r = server(dns.rcode.NOERROR, {("ex.ca", "DS"): [DS]}).resolver()
    assert r.query("ex.ca", "DS") == [DS.lower()]


@pytest.mark.parametrize("rcode", [dns.rcode.NXDOMAIN, dns.rcode.NOERROR])
def test_no_record_is_an_empty_list(server, rcode):
    assert server(rcode).resolver().query("ex.ca", "DS") == []


@pytest.mark.parametrize("rcode", [dns.rcode.SERVFAIL, dns.rcode.REFUSED])
def test_server_failure_raises_instead_of_meaning_no_record(server, rcode):
    with pytest.raises(DnsError, match="server failure"):
        server(rcode).resolver().query("ex.ca", "DS")


def test_server_failure_is_not_cached(server):
    s = server(dns.rcode.SERVFAIL)
    r = s.resolver()
    for _ in range(2):
        with pytest.raises(DnsError):
            r.query("ex.ca", "TXT")
    assert s.queries >= 2


def test_dnssec_is_an_error_not_a_warning_when_the_resolver_fails(server):
    """The bug this fixes: a resolver that SERVFAILs DS queries made signed domains look unsigned."""
    f = dns_domain.check_dnssec(server(dns.rcode.SERVFAIL).resolver(), "ex.ca")
    assert f.status == ERROR and "SERVFAIL" in f.detail


def test_dnssec_still_passes_and_warns_normally(server):
    assert dns_domain.check_dnssec(server(dns.rcode.NOERROR, {("ex.ca", "DS"): [DS]}).resolver(), "ex.ca").status == PASS
    assert dns_domain.check_dnssec(server(dns.rcode.NOERROR).resolver(), "ex.ca").status == WARN


def test_dmarc_is_not_reported_missing_when_the_resolver_fails(server):
    findings = mail.check_dmarc(server(dns.rcode.SERVFAIL).resolver(), "ex.ca")
    assert findings and all(f.status == ERROR for f in findings)
