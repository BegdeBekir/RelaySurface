import argparse

from relaysurface import _ntlm as ntlm
from relaysurface import cli


def args(**kw):
    a = argparse.Namespace(user=None, password=None, domain="", hashes=None, smb_port=445, timeout=1, http_ports=[80, 443], tls_ports=[],
                           no_smb=False, no_ldap=False, no_http=False, no_epa=False, mssql_ports=[1433], no_mssql=True)
    a.__dict__.update(kw)
    return a


def patch(monkeypatch, smb=("not required", "SMB 3.1.1"), dc="", posture=None, ntlm_paths=(), open_ports=(80, 443)):
    monkeypatch.setattr(cli, "smb_signing", lambda h, a: smb)
    monkeypatch.setattr(cli, "is_dc", lambda h, t: dc)
    monkeypatch.setattr(cli.LS, "relay_posture", lambda h, c, t: posture or {
        "signing": "required", "channel_binding": "required", "ldaps": "TLSv1.3", "evidence": {}})

    class Conn:
        def close(self):
            pass

    def conn(addr, timeout):
        if addr[1] not in open_ports:
            raise ConnectionRefusedError()
        return Conn()
    monkeypatch.setattr(cli.socket, "create_connection", conn)
    challenge = ntlm.Challenge(0, b"\x00" * 8)
    monkeypatch.setattr(cli.ntlminfo, "via_http", lambda h, port, tls, t, paths: (challenge, paths[0]) if (port, paths[0]) in ntlm_paths else (None, ""))


def test_member_server_smb_and_http(monkeypatch):
    patch(monkeypatch, ntlm_paths={(80, "/certsrv/"), (443, "/EWS/Exchange.asmx")})
    rows, findings = cli.audit("10.0.0.5", args())
    by = {f.check: f for f in findings}
    assert by["relay-smb-signing"].severity == "medium"
    assert by["relay-http-ntlm"].severity == "high" and "ESC8" in by["relay-http-ntlm"].detail
    assert by["relay-https-ntlm"].evidence["endpoints"] == ["443/EWS/Exchange.asmx"]
    assert {r["relayable"] for r in rows if r["service"] == "HTTPS"} == {"check EPA"}


def test_dc_ldap(monkeypatch):
    patch(monkeypatch, smb=("not required", "SMB 3.1.1"), dc="dc01.corp.local",
          posture={"signing": "not required", "channel_binding": "not required", "ldaps": "TLSv1.2", "evidence": {"signing": "x"}})
    rows, findings = cli.audit("10.0.0.10", args(no_http=True))
    by = {f.check: f for f in findings}
    assert by["relay-smb-signing"].severity == "high"  # on a DC
    assert by["relay-ldap-signing"].severity == "high"
    assert by["relay-ldaps-channel-binding"].severity == "medium"
    assert [r["service"] for r in rows] == ["SMB", "LDAP", "LDAPS"]


def test_hardened_host(monkeypatch):
    patch(monkeypatch, smb=("required", "SMB 3.1.1"), dc="dc01", open_ports=())
    rows, findings = cli.audit("10.0.0.10", args())
    assert findings == [] and all(r["relayable"] == "no" for r in rows)


def test_nothing_reachable(monkeypatch):
    patch(monkeypatch, smb=("no SMB", ""), open_ports=())
    assert cli.audit("10.0.0.9", args()) is None
