import socket
import struct
import threading

import pytest

from scorecard.checks import pqc
from scorecard.models import Finding
from scorecard.scoring import remediation_plan, score


# ---------- helpers: parse our ClientHello, build fake server replies ----------

def _client_hello_exts(record: bytes) -> dict[int, bytes]:
    assert record[0] == 0x16 and record[5] == 0x01            # handshake record, ClientHello
    body = record[9:]
    p = 2 + 32
    p += 1 + body[p]                                           # session id
    p += 2 + struct.unpack("!H", body[p:p + 2])[0]             # cipher suites
    p += 1 + body[p]                                           # compression
    end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    exts = {}
    while p < end:
        t, n = struct.unpack("!HH", body[p:p + 4])
        exts[t] = body[p + 4:p + 4 + n]
        p += 4 + n
    return exts


def server_hello(group: int | None, version: int = 0x0304, hrr: bool = False) -> bytes:
    exts = b""
    if version == 0x0304:
        exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
        if group is not None:
            share = struct.pack("!H", group) if hrr else struct.pack("!H", group) + struct.pack("!H", 32) + b"\x00" * 32
            exts += struct.pack("!HH", 0x0033, len(share)) + share
    random = pqc.HRR_RANDOM if hrr else b"\x11" * 32
    body = (b"\x03\x03" + random + b"\x20" + b"\x22" * 32 +
            struct.pack("!H", 0x1301 if version == 0x0304 else 0xC02F) + b"\x00" +
            struct.pack("!H", len(exts)) + exts)
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def parse_sh(record: bytes) -> dict:
    return pqc.parse_server_hello(record[9:])


# ---------- ClientHello shape ----------

def test_client_hello_offers_hybrid_group():
    rec = pqc.build_client_hello("ex.ca")
    assert struct.unpack("!H", rec[3:5])[0] == len(rec) - 5
    exts = _client_hello_exts(rec)
    groups = [struct.unpack("!H", exts[0x000A][i:i + 2])[0] for i in range(2, len(exts[0x000A]), 2)]
    assert groups[0] == pqc.X25519MLKEM768 and 0x001D in groups
    assert b"ex.ca" in exts[0x0000]
    assert exts[0x002B][1:3] == b"\x03\x04"                   # offers TLS 1.3 first
    ks = exts[0x0033]
    gid, n = struct.unpack("!HH", ks[2:6])
    assert gid == pqc.X25519MLKEM768 and n == pqc.MLKEM768_EK_LEN + 32


def test_mlkem_key_is_well_formed():
    ek = pqc._mlkem768_encap_key()
    assert len(ek) == pqc.MLKEM768_EK_LEN
    for i in range(0, 1152, 3):                               # every 12-bit coefficient must be < q
        a = ek[i] | ((ek[i + 1] & 0x0F) << 8)
        b = (ek[i + 1] >> 4) | (ek[i + 2] << 4)
        assert a < pqc.MLKEM_Q and b < pqc.MLKEM_Q


# ---------- ServerHello parsing ----------

def test_parse_pq_server_hello():
    sh = parse_sh(server_hello(pqc.X25519MLKEM768))
    assert sh == {"hrr": False, "version": "TLSv1.3", "cipher": "0x1301", "group_id": 0x11EC}


def test_parse_hrr_and_tls12():
    hrr = parse_sh(server_hello(0x0017, hrr=True))
    assert hrr["hrr"] and hrr["group_id"] == 0x0017
    t12 = parse_sh(server_hello(None, version=0x0303))
    assert t12["version"] == "TLSv1.2" and t12["group_id"] is None


# ---------- probe against a local fake server (one connection only) ----------

@pytest.fixture
def fake_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    state = {"reply": b"", "connections": 0, "hello": b""}

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            state["connections"] += 1
            with conn:
                conn.settimeout(3)
                data = conn.recv(5)
                n = struct.unpack("!H", data[3:5])[0]
                while len(data) < 5 + n:
                    data += conn.recv(5 + n - len(data))
                state["hello"] = data
                conn.sendall(state["reply"])

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1], state
    srv.close()


@pytest.mark.parametrize("reply,group,pq,version", [
    (server_hello(pqc.X25519MLKEM768), "X25519MLKEM768", True, "TLSv1.3"),
    (server_hello(0x001D), "x25519", False, "TLSv1.3"),
    (server_hello(0x0017, hrr=True), "secp256r1", False, "TLSv1.3"),
    (server_hello(None, version=0x0303), None, False, "TLSv1.2"),
])
def test_probe(fake_server, monkeypatch, reply, group, pq, version):
    port, state = fake_server
    state["reply"] = reply
    real = socket.create_connection
    monkeypatch.setattr(pqc.socket, "create_connection", lambda addr, timeout: real(("127.0.0.1", port), timeout))
    res = pqc.probe("127.0.0.1", "ex.ca")
    assert res["ok"] and res["group"] == group and res["pq"] is pq and res["version"] == version
    assert state["connections"] == 1                          # exactly one handshake, nothing more


def test_probe_alert_and_refused(fake_server, monkeypatch):
    port, state = fake_server
    state["reply"] = b"\x15\x03\x03\x00\x02\x02\x28"           # fatal handshake_failure
    real = socket.create_connection
    monkeypatch.setattr(pqc.socket, "create_connection", lambda addr, timeout: real(("127.0.0.1", port), timeout))
    res = pqc.probe("127.0.0.1", "ex.ca")
    assert not res["ok"] and "alert 40" in res["error"]
    monkeypatch.setattr(pqc.socket, "create_connection", lambda addr, timeout: (_ for _ in ()).throw(OSError("refused")))
    assert pqc.probe("127.0.0.1", "ex.ca")["error"].startswith("OSError")


# ---------- assessment: informational, never graded ----------

CERT = {"sig_alg": "ecdsa-with-SHA256", "key": "EC secp256r1"}


def test_assess_ready():
    f = pqc.assess("ex.ca", {"ok": True, "version": "TLSv1.3", "group": "X25519MLKEM768", "pq": True}, CERT)
    assert f.status == "info" and f.weight == 0 and f.id == "pq_kex"
    assert f.detail.startswith("Ready") and "ecdsa-with-SHA256" in f.detail and not f.tech_fix
    assert f.data["post_quantum"] is True and f.data["cert_signature"] == "ecdsa-with-SHA256"


def test_assess_classical_and_tls12():
    f = pqc.assess("ex.ca", {"ok": True, "version": "TLSv1.3", "group": "x25519", "pq": False}, CERT)
    assert f.status == "info" and f.detail.startswith("Not yet") and "X25519MLKEM768" in f.tech_fix
    g = pqc.assess("ex.ca", {"ok": True, "version": "TLSv1.2", "group": None, "pq": False}, None)
    assert "TLS 1.3" in g.detail and g.data["tls_version"] == "TLSv1.2"
    e = pqc.assess("ex.ca", {"ok": False, "error": "timeout"}, CERT)
    assert e.status == "info" and "couldn't test" in e.detail


def test_pq_finding_never_changes_grade():
    base = [Finding("a", "web", "A", "pass", weight=2), Finding("b", "web", "B", "warn", weight=1)]
    no_pq = pqc.assess("ex.ca", {"ok": True, "version": "TLSv1.3", "group": "x25519", "pq": False}, CERT)
    assert score(base) == score(base + [no_pq])
    assert all(p["id"] != "pq_kex" for p in remediation_plan(base + [no_pq]))
