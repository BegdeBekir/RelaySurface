"""SQL Server relay target and HTTPS Extended Protection verification (with -u)."""
import argparse
import base64
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading

import pytest

from relaysurface import _ntlm as ntlm
from relaysurface import cli

CRLF = b"\r\n"


def args(**kw):
    a = argparse.Namespace(user=None, password=None, domain="", hashes=None, smb_port=445, timeout=2, http_ports=[], tls_ports=[],
                           no_smb=True, no_ldap=True, no_http=True, no_epa=False, mssql_ports=[], no_mssql=False)
    a.__dict__.update(kw)
    return a


def serve(handler, ctx=None):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                if ctx is not None:
                    c = ctx.wrap_socket(c, server_side=True)
                handler(c)
            except (OSError, ssl.SSLError):
                pass
            finally:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def tds_answer(enc):
    opts = [(0, bytes([15, 0]) + struct.pack(">H", 4153) + b"\x00\x00"), (1, bytes([enc]))]
    off = 5 * len(opts) + 1
    hdr, data = b"", b""
    for t, v in opts:
        hdr += struct.pack(">BHH", t, off + len(data), len(v))
        data += v
    payload = hdr + b"\xff" + data
    return struct.pack(">BBHHBB", 0x04, 1, 8 + len(payload), 0, 1, 0) + payload


def test_mssql_relay_target():
    def h(c):
        c.recv(4096)
        c.sendall(tds_answer(0))
    srv, port = serve(h)
    try:
        assert cli.mssql_prelogin("127.0.0.1", port, 2) == ("SQL Server 2019 (15.0.4153)", 0)
        rows, findings = cli.audit("127.0.0.1", args(mssql_ports=[port]))
        assert rows[0]["service"] == "MSSQL" and rows[0]["relayable"] == "check EPA" and "off (login packet only)" in rows[0]["detail"]
        assert findings[0].check == "relay-mssql-ntlm" and findings[0].severity == "low"
    finally:
        srv.close()


def test_not_mssql():
    def h(c):
        c.recv(4096)
        c.sendall(b"HTTP/1.0 400 Bad Request" + CRLF + CRLF)
    srv, port = serve(h)
    try:
        assert cli.mssql_prelogin("127.0.0.1", port, 2) is None
    finally:
        srv.close()


# --- Extended Protection -------------------------------------------------------------------------------------------------------

def tls_ctx():
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl not available to make a throwaway test certificate")
    d = tempfile.mkdtemp()
    key, crt = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
    r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1",
                        "-subj", "/CN=ca01.corp.local"], capture_output=True)
    if r.returncode:
        pytest.skip("openssl could not make a certificate")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    with open(crt) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return ctx, der


def challenge_blob():
    info = struct.pack("<HH", 2, 8) + "CORP".encode("utf-16-le") + struct.pack("<HH", 0, 0)
    flags = 0xE2898215
    body = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", 8, 8, 56) + struct.pack("<I", flags) + os.urandom(8) + bytes(8)
    body += struct.pack("<HHI", len(info), len(info), 64) + bytes(8)
    body = body[:56] + "CORP".encode("utf-16-le") + info
    return body


def cbt_of(auth: bytes):
    """The MsvAvChannelBindings value in an AUTHENTICATE message (None when absent)."""
    ln, _, off = struct.unpack_from("<HHI", auth, 20)
    nt = auth[off:off + ln]
    info = nt[16 + 28:]
    p = 0
    while p + 4 <= len(info):
        aid, alen = struct.unpack_from("<HH", info, p)
        if aid == 0:
            return None
        if aid == 10:
            return info[p + 4:p + 4 + alen]
        p += 4 + alen
    return None


def epa_server(required, cert_der):
    want = ntlm.tls_cbt(cert_der)

    def h(c):
        f = c.makefile("rb")
        while True:
            line = f.readline()
            if not line:
                return
            auth = None
            while line not in (CRLF, b""):
                if line.lower().startswith(b"authorization: ntlm "):
                    auth = base64.b64decode(line.split(b" ", 2)[2].strip())
                line = f.readline()
            if auth is None or auth[8] == 1:
                tok = base64.b64encode(challenge_blob())
                c.sendall(b"HTTP/1.1 401 Unauthorized" + CRLF + b"WWW-Authenticate: NTLM " + tok + CRLF + b"Content-Length: 0" + CRLF + CRLF)
                continue
            ok = (not required) or cbt_of(auth) == want
            c.sendall((b"HTTP/1.1 200 OK" if ok else b"HTTP/1.1 401 Unauthorized") + CRLF + b"Content-Length: 0" + CRLF + CRLF)
    return h


@pytest.mark.parametrize("required,state,verdict", [(False, "off", "yes"), (True, "required", "no")])
def test_epa_verification(monkeypatch, required, state, verdict):
    ctx, der = tls_ctx()
    srv, port = serve(epa_server(required, der), ctx)
    try:
        a = args(user="alice", password="pw", domain="CORP", no_http=False, http_ports=[port], tls_ports=[port])
        assert cli.epa_check("127.0.0.1", port, "/certsrv/", a)[0] == state
        monkeypatch.setattr(cli, "http_endpoints", lambda host, a: [(port, True, "/certsrv/")])
        rows, findings = cli.audit("127.0.0.1", a)
        assert rows[0]["relayable"] == verdict
        checks = {f.check: f for f in findings}
        if required:
            assert not checks
        else:
            assert checks["relay-https-no-epa"].severity == "high" and "relay-https-ntlm" not in checks
    finally:
        srv.close()


def test_with_av_replaces_and_terminates():
    info = struct.pack("<HH", 2, 2) + b"AB" + struct.pack("<HH", 10, 16) + bytes(16) + struct.pack("<HH", 0, 0)
    out = ntlm.with_av(info, 10, b"\x01" * 16)
    assert out == struct.pack("<HH", 2, 2) + b"AB" + struct.pack("<HH", 10, 16) + b"\x01" * 16 + struct.pack("<HH", 0, 0)
