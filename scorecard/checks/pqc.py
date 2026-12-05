"""Post-quantum key exchange check (informational, passive).

We send ONE ordinary TLS ClientHello - the same shape a current Chrome/Firefox sends - offering the
hybrid group X25519MLKEM768 (plus classical x25519 / P-256 / P-384 as fallbacks), read the server's
reply (ServerHello or HelloRetryRequest) to see which key-exchange group it picked, then close the
connection. Nothing else is sent: no retries, no extra handshakes, no attack traffic.

The certificate signature algorithm comes from the certificate the normal TLS probe already fetched
(in TLS 1.3 the certificate is encrypted, so we don't need to finish this handshake to learn it).

The result is reported as an INFO finding with weight 0, so it never changes the grade.
"""
from __future__ import annotations

import secrets
import socket
import struct

from ..models import Finding, INFO

CAT = "web"
TIMEOUT = 6

X25519MLKEM768 = 0x11EC
GROUP_NAMES = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x6399}
OFFERED_GROUPS = (X25519MLKEM768, 0x001D, 0x0017, 0x0018)
VERSION_NAMES = {0x0304: "TLSv1.3", 0x0303: "TLSv1.2", 0x0302: "TLSv1.1", 0x0301: "TLSv1"}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# ML-KEM-768 encapsulation key: 3 polynomials x 256 coefficients (12 bits each, < q) + 32-byte seed.
MLKEM_Q = 3329
MLKEM768_EK_LEN = 1184


def _mlkem768_encap_key() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (every coefficient < q, so servers accept it).

    We never complete the handshake, so we don't need the matching decapsulation key.
    """
    out = bytearray()
    for _ in range(3 * 256 // 2):
        a, b = secrets.randbelow(MLKEM_Q), secrets.randbelow(MLKEM_Q)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    out += secrets.token_bytes(32)
    return bytes(out)


def _x25519_public() -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    return X25519PrivateKey.generate().public_key().public_bytes_raw()


def _ext(etype: int, body: bytes) -> bytes:
    return struct.pack("!HH", etype, len(body)) + body


def _vec16(b: bytes) -> bytes:
    return struct.pack("!H", len(b)) + b


def build_client_hello(host: str) -> bytes:
    """Return a complete TLS record holding a browser-like ClientHello that offers X25519MLKEM768."""
    name = host.encode("idna")
    x25519 = _x25519_public()
    hybrid = _mlkem768_encap_key() + x25519          # ML-KEM share first, then X25519 (per the IETF draft)
    shares = (struct.pack("!H", X25519MLKEM768) + _vec16(hybrid) +
              struct.pack("!H", 0x001D) + _vec16(x25519))
    sig_algs = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)
    exts = b"".join([
        _ext(0x0000, _vec16(b"\x00" + _vec16(name))),                              # server_name
        _ext(0x000A, _vec16(b"".join(struct.pack("!H", g) for g in OFFERED_GROUPS))),  # supported_groups
        _ext(0x000B, b"\x01\x00"),                                                 # ec_point_formats
        _ext(0x000D, _vec16(b"".join(struct.pack("!H", s) for s in sig_algs))),   # signature_algorithms
        _ext(0x0010, _vec16(b"\x08http/1.1")),                                     # ALPN
        _ext(0x0017, b""),                                                         # extended_master_secret
        _ext(0x002B, b"\x04\x03\x04\x03\x03"),                                     # supported_versions 1.3, 1.2
        _ext(0x002D, b"\x01\x01"),                                                 # psk_key_exchange_modes
        _ext(0x0033, _vec16(shares)),                                              # key_share
        _ext(0xFF01, b"\x00"),                                                     # renegotiation_info
    ])
    suites = (0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8)
    body = (b"\x03\x03" + secrets.token_bytes(32) + b"\x20" + secrets.token_bytes(32) +
            _vec16(b"".join(struct.pack("!H", s) for s in suites)) + b"\x01\x00" + _vec16(exts))
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello(msg: bytes) -> dict:
    """Parse a ServerHello handshake body (without the 4-byte handshake header)."""
    legacy = struct.unpack("!H", msg[0:2])[0]
    random = msg[2:34]
    sid_len = msg[34]
    p = 35 + sid_len
    cipher = struct.unpack("!H", msg[p:p + 2])[0]
    p += 3                                            # cipher suite + compression method
    out = {"hrr": random == HRR_RANDOM, "version": VERSION_NAMES.get(legacy, hex(legacy)),
           "cipher": f"0x{cipher:04X}", "group_id": None}
    if p + 2 > len(msg):
        return out
    end = p + 2 + struct.unpack("!H", msg[p:p + 2])[0]
    p += 2
    while p + 4 <= end:
        etype, elen = struct.unpack("!HH", msg[p:p + 4])
        data = msg[p + 4:p + 4 + elen]
        if etype == 0x002B and len(data) >= 2:
            v = struct.unpack("!H", data[:2])[0]
            out["version"] = VERSION_NAMES.get(v, hex(v))
        elif etype == 0x0033 and len(data) >= 2:
            out["group_id"] = struct.unpack("!H", data[:2])[0]
        p += 4 + elen
    return out


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("server closed the connection")
        buf += chunk
    return buf


def read_server_hello(sock: socket.socket) -> dict:
    """Read records until the first handshake message; return parsed ServerHello or an alert."""
    hs = b""
    for _ in range(8):
        rtype, _ver, length = struct.unpack("!BHH", _recv_exact(sock, 5))
        payload = _recv_exact(sock, length)
        if rtype == 0x15:                                 # alert
            desc = payload[1] if len(payload) > 1 else -1
            return {"alert": desc}
        if rtype != 0x16:
            continue
        hs += payload
        if len(hs) >= 4:
            mlen = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + mlen:
                if hs[0] != 2:
                    raise ValueError(f"unexpected handshake message type {hs[0]}")
                return parse_server_hello(hs[4:4 + mlen])
    raise ValueError("no ServerHello received")


def probe(ip: str, host: str) -> dict:
    """One ClientHello, read the reply, close. Never raises.

    Returns {ok, error, version, group_id, group, pq, hrr}.
    """
    out = {"ok": False, "error": None, "version": None, "group_id": None, "group": None, "pq": False, "hrr": False}
    try:
        with socket.create_connection((ip, 443), timeout=TIMEOUT) as s:
            s.sendall(build_client_hello(host))
            sh = read_server_hello(s)
    except (OSError, ValueError, struct.error, IndexError) as e:
        out["error"] = f"{e.__class__.__name__}: {e}"
        return out
    if "alert" in sh:
        out["error"] = f"server refused the handshake (TLS alert {sh['alert']})"
        return out
    gid = sh["group_id"]
    out.update(ok=True, version=sh["version"], hrr=sh["hrr"], group_id=gid,
               group=GROUP_NAMES.get(gid, f"0x{gid:04X}") if gid is not None else None,
               pq=gid in PQ_GROUPS)
    return out


def _plain_sig(sig_alg: str | None) -> str:
    if not sig_alg:
        return "unknown"
    s = sig_alg.lower()
    if "ml-dsa" in s or "mldsa" in s or "slh-dsa" in s:
        return f"{sig_alg} (post-quantum)"
    return sig_alg


def assess(host: str, res: dict, cert: dict | None = None) -> Finding:
    f = Finding("pq_kex", CAT, "Post-quantum key exchange", INFO, "low", 0)
    sig = (cert or {}).get("sig_alg")
    key = (cert or {}).get("key")
    f.data = {"host": host, "tls_version": res.get("version"), "group": res.get("group"),
              "post_quantum": bool(res.get("pq")), "cert_signature": sig, "cert_key": key,
              "grade_impact": "none (informational)"}
    cert_line = ""
    if sig:
        cert_line = f" The site's certificate is signed with {_plain_sig(sig)}" + (f" ({key} key)." if key else ".")
        if "post-quantum" not in _plain_sig(sig):
            cert_line += (" Certificates across the public web are still classical; post-quantum certificates "
                          "aren't widely available yet, so that is expected.")
    if not res.get("ok"):
        f.detail = (f"We couldn't test post-quantum key exchange on {host} ({res.get('error') or 'no answer'}). "
                    "This doesn't affect your grade.")
        return f
    version = res.get("version")
    if res.get("pq"):
        f.data["summary"] = "Ready: the website uses post-quantum protected encryption for new connections."
        f.detail = (f"Ready. {host} chose the hybrid post-quantum key exchange {res['group']} over {version}. "
                    "That means encrypted traffic recorded today should stay private even if large quantum "
                    "computers arrive later." + cert_line)
        return f
    if version != "TLSv1.3":
        f.data["summary"] = "Not yet: the website only speaks TLS 1.2, which can't use post-quantum key exchange."
        f.detail = (f"Not yet. {host} answered with {version or 'an older TLS version'}, and post-quantum key exchange "
                    "needs TLS 1.3. Today's connections are still protected by classical encryption." + cert_line)
        f.tech_fix = ("Enable TLS 1.3 on the web server or CDN, then turn on the X25519MLKEM768 hybrid group "
                      "(on by default with Cloudflare, and in servers built on OpenSSL 3.5+).")
        return f
    how = "asked our client to retry with" if res.get("hrr") else "chose"
    f.data["summary"] = "Not yet: the website uses classical (non-post-quantum) key exchange."
    f.detail = (f"Not yet. We offered the post-quantum hybrid X25519MLKEM768, but {host} {how} the classical "
                f"{res.get('group') or 'key exchange'} over {version}. Connections are secure today; the gap is "
                "that traffic recorded now could be decrypted if large quantum computers arrive later." + cert_line)
    f.tech_fix = ("Turn on the X25519MLKEM768 hybrid group: it's on by default at Cloudflare's edge and in recent "
                  "browsers; for your own server, use OpenSSL 3.5+ (or a recent BoringSSL/AWS-LC) and list "
                  "X25519MLKEM768 first in the server's groups/curves setting.")
    return f
