"""Network helpers: domain validation, DNS resolver wrapper, SSRF guard."""
from __future__ import annotations

import ipaddress
import re
from typing import Protocol

import dns.exception
import dns.resolver

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example")


class InvalidDomain(ValueError):
    pass


def normalize_domain(raw: str) -> str:
    """Turn user input like 'https://www.Example.ca/path' into 'example.ca'-style host.

    Keeps a leading 'www.' stripped so we score the organisation's apex domain.
    """
    if not raw or not isinstance(raw, str):
        raise InvalidDomain("Enter a domain such as example.ca")
    d = raw.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)   # scheme
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    d = d.split("@")[-1]                           # user@host
    d = d.split(":", 1)[0].rstrip(".")             # port, trailing dot
    if d.startswith("www."):
        d = d[4:]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise InvalidDomain("That domain name isn't valid") from e
    try:
        ipaddress.ip_address(d)
        raise InvalidDomain("Enter a domain name, not an IP address")
    except ValueError:
        pass
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(LABEL.match(l) for l in labels):
        raise InvalidDomain("That domain name isn't valid")
    if not re.match(r"^[a-z]{2,63}$|^xn--[a-z0-9-]+$", labels[-1]):
        raise InvalidDomain("That domain name isn't valid")
    if any(d.endswith(s) or d == s[1:] for s in BLOCKED_SUFFIXES):
        raise InvalidDomain("Internal or reserved domains can't be scanned")
    return d


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


class DnsLookup(Protocol):
    def query(self, name: str, rtype: str) -> list[str]: ...


class DnsError(RuntimeError):
    pass


class Resolver:
    """Thin wrapper over dnspython. Returns [] for NXDOMAIN/NoAnswer; raises DnsError on timeouts and server failures."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 4.0):
        self._r = dns.resolver.Resolver()
        if nameservers:
            self._r.nameservers = nameservers
        self._r.lifetime = timeout
        self._cache: dict[tuple[str, str], list[str]] = {}

    def query(self, name: str, rtype: str) -> list[str]:
        key = (name.lower(), rtype)
        if key in self._cache:
            return self._cache[key]
        try:
            ans = self._r.resolve(name, rtype)
            if rtype == "TXT":
                out = [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
            else:
                out = [r.to_text() for r in ans]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            out = []
        except dns.resolver.NoNameservers as e:
            # Every server answered SERVFAIL (or refused): we couldn't look, which is not the same as
            # "no record". Treated like a timeout, so the finding is an error and doesn't count.
            raise DnsError(f"DNS server failure for {name} {rtype} (SERVFAIL); couldn't check") from e
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout) as e:
            raise DnsError(f"DNS timeout for {name} {rtype}") from e
        self._cache[key] = out
        return out


def public_addresses(resolver: DnsLookup, host: str) -> tuple[list[str], list[str]]:
    """Return (public_ips, non_public_ips) for host's A/AAAA records."""
    ips: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            ips += resolver.query(host, rtype)
        except DnsError:
            pass
    pub = [i for i in ips if is_public_ip(i)]
    return pub, [i for i in ips if i not in pub]
