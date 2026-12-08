"""RelaySurface — where can a captured or coerced NTLM authentication be relayed? SMB without required signing, DC
LDAP without signing, LDAPS without channel binding, and HTTP(S) endpoints that accept NTLM (AD CS Web Enrollment,
Exchange, SharePoint, SSRS, IIS sites). Read-only: only negotiate / challenge exchanges and binds that fail."""
from __future__ import annotations

import functools
import socket
import struct

from . import __version__
from . import _core as core
from . import _ldap as L
from . import _ldapsec as LS
from . import _ntlminfo as ntlminfo
from . import _smb as smb

HTTP_PATHS = ("/certsrv/", "/EWS/Exchange.asmx", "/autodiscover/autodiscover.xml", "/Microsoft-Server-ActiveSync", "/owa/",
              "/ReportServer", "/_vti_bin/", "/rpc/", "/")
HIGH_VALUE_HTTP = {"/certsrv/": "AD CS Web Enrollment (ESC8)", "/EWS/Exchange.asmx": "Exchange Web Services",
                   "/autodiscover/autodiscover.xml": "Exchange Autodiscover", "/Microsoft-Server-ActiveSync": "Exchange ActiveSync",
                   "/owa/": "Outlook Web Access", "/ReportServer": "SQL Server Reporting Services", "/_vti_bin/": "SharePoint / IIS",
                   "/rpc/": "RPC over HTTP (Outlook Anywhere)", "/": "web site root"}


def smb_signing(host: str, args) -> tuple[str, str]:
    p = smb.probe_dialects(host, args.smb_port, args.timeout)
    if p["dialects"]:
        return ("required" if p["signing_required"] else "not required"), "SMB " + "/".join(p["dialects"])
    try:
        info = smb.smb1_probe(host, args.smb_port, args.timeout, check_ms17=False)
    except (OSError, ConnectionError, struct.error, ValueError):
        return "no SMB", ""
    if info.supported:
        return ("required" if info.signing_required else "not required"), "SMB1 only"
    return "no SMB", ""


def is_dc(host: str, timeout: float) -> str:
    try:
        with L.LDAP(host, 389, False, timeout) as c:
            c.bind_anonymous()
            root = c.rootdse(["defaultNamingContext", "dnsHostName"])
            return root.get("dnsHostName") or root.get("defaultNamingContext")
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError):
        return ""


def http_endpoints(host: str, args) -> list[tuple[int, bool, str]]:
    out = []
    for port in args.http_ports:
        try:
            socket.create_connection((host, port), timeout=args.timeout).close()
        except OSError:
            continue
        tls = port in (443, 8443, 4443, 9443) or port in args.tls_ports
        for path in HTTP_PATHS:
            ch, _ = ntlminfo.via_http(host, port, tls, args.timeout, (path,))
            if ch:
                out.append((port, tls, path))
    return out


def audit(host: str, args):
    rows, findings = [], []
    creds = L.creds_from_args(args)

    def row(service, port, relayable, detail):
        rows.append({"host": host, "service": service, "port": port, "relayable": relayable, "detail": detail})

    if not args.no_smb:
        st, why = smb_signing(host, args)
        if st != "no SMB":
            row("SMB", args.smb_port, "yes" if st == "not required" else "no", "signing %s (%s)" % (st, why))
    dc = "" if args.no_ldap else is_dc(host, args.timeout)
    if dc:
        lp = LS.relay_posture(host, creds, args.timeout)
        row("LDAP", 389, {"not required": "yes", "required": "no"}.get(lp["signing"], "unknown"),
            "DC %s: signing %s (%s)" % (dc, lp["signing"], lp["evidence"].get("signing", "")))
        if lp["ldaps"] != "no":
            row("LDAPS", 636, {"not required": "yes", "required": "no"}.get(lp["channel_binding"], "unknown"),
                "channel binding %s (%s)" % (lp["channel_binding"], lp["evidence"].get("channel_binding", "")))
        if lp["signing"] == "not required":
            findings.append(core.Finding(host, 389, "relay-ldap-signing", "NTLM can be relayed to LDAP on DC %s" % dc, "high",
                                         "LDAP signing is not required on %s: a relayed NTLM authentication (from SMB coercion, WebDAV, "
                                         "mitm6 / WPAD) can create computer accounts, set RBCD or shadow credentials and modify ACLs. "
                                         "Relaying from SMB needs the source to omit signing (drop-the-MIC / unsigned clients); from "
                                         "HTTP (WebClient, WPAD) it works directly." % dc,
                                         {"evidence": lp["evidence"].get("signing", "")},
                                         "Require LDAP signing (domain controller policy 'LDAP server signing requirements' = Require "
                                         "signing; enforced by default on Windows Server 2025)."))
        if lp["channel_binding"] == "not required":
            findings.append(core.Finding(host, 636, "relay-ldaps-channel-binding", "NTLM can be relayed to LDAPS on DC %s" % dc, "medium",
                                         "LDAPS channel binding is not enforced on %s, so NTLM relayed over TLS reaches LDAP even where "
                                         "signing is required on 389." % dc, {"evidence": lp["evidence"].get("channel_binding", "")},
                                         "Set 'LDAP server channel binding token requirements' to Always."))
    smb_rows = [r for r in rows if r["service"] == "SMB" and r["relayable"] == "yes"]
    if smb_rows:
        findings.append(core.Finding(host, args.smb_port, "relay-smb-signing", "SMB signing not required%s" % (" on a DC" if dc else ""),
                                     "high" if dc else "medium",
                                     "%s accepts SMB sessions without signing (%s): NTLM authentications relayed to it give the "
                                     "victim's access (admin relay = remote code execution)." % (host, smb_rows[0]["detail"]),
                                     {"detail": smb_rows[0]["detail"]},
                                     "Require SMB signing on all hosts ('Microsoft network server: Digitally sign communications "
                                     "(always)'); default on Windows 11 24H2 / Server 2025."))
    if not args.no_http:
        eps = http_endpoints(host, args)
        for port, tls, path in eps:
            what = HIGH_VALUE_HTTP.get(path, path)
            row("HTTPS" if tls else "HTTP", port, "check EPA" if tls else "yes", "NTLM on %s%s (%s)" % (
                ("https://" if tls else "http://") + host + ":%d" % port, path, what))
        plain = [(p, path) for p, tls, path in eps if not tls]
        secure = [(p, path) for p, tls, path in eps if tls]
        if plain:
            esc8 = any(path == "/certsrv/" for _, path in plain)
            findings.append(core.Finding(host, plain[0][0], "relay-http-ntlm", "HTTP endpoints accept NTLM without TLS", "high" if esc8 else "medium",
                                         "NTLM over plain HTTP cannot be protected by Extended Protection, so these endpoints are relay "
                                         "targets: %s.%s" % (", ".join("%d%s" % (p, path) for p, path in plain),
                                                             " /certsrv/ is AD CS Web Enrollment: relaying a DC there gives a DC "
                                                             "certificate (ESC8)." if esc8 else ""),
                                         {"endpoints": ["%d%s" % (p, path) for p, path in plain]},
                                         "Serve these sites over HTTPS only with Extended Protection for Authentication = Required, or "
                                         "switch them to Kerberos-only (disable NTLM providers)."))
        if secure:
            findings.append(core.Finding(host, secure[0][0], "relay-https-ntlm", "HTTPS endpoints accept NTLM (verify EPA)", "low",
                                         "These endpoints accept NTLM over TLS: %s. Without Extended Protection for Authentication they "
                                         "are relay targets too; EPA cannot be verified without an account." % ", ".join(
                                             "%d%s" % (p, path) for p, path in secure),
                                         {"endpoints": ["%d%s" % (p, path) for p, path in secure]},
                                         "Set Extended Protection to Required on each IIS site / application."))
    if not rows:
        return None
    return rows, findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "ldap", "http", "https"), ports=(445, 389, 80, 443))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("relaysurface", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if args.relayable_only:
        report.results = [r for r in report.results if r["relayable"] in ("yes", "check EPA")]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("service", "SERVICE"), ("port", "PORT"), ("relayable", "RELAY TARGET"), ("detail", "DETAIL")]


def ports(spec: str) -> list[int]:
    return core.parse_ports(spec)


def parser():
    p = core.base_parser("relaysurface", "NTLM relay targets: SMB without signing, DC LDAP without signing, LDAPS without channel "
                         "binding, HTTP(S) endpoints accepting NTLM.", __version__,
                         epilog="examples:\n  relaysurface 10.0.0.0/24\n  relaysurface --from scan.json --relayable-only -o relay.json")
    a = p.add_argument_group("credentials (optional: makes the LDAP results measured instead of inferred)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes")
    g = p.add_argument_group("options")
    g.add_argument("--http-ports", type=ports, default=[80, 443], help="HTTP(S) ports to test for NTLM (default 80,443)")
    g.add_argument("--tls-ports", type=ports, default=[], help="extra ports that speak TLS")
    g.add_argument("--no-smb", action="store_true", help="skip the SMB signing check")
    g.add_argument("--no-ldap", action="store_true", help="skip the DC LDAP checks")
    g.add_argument("--no-http", action="store_true", help="skip the HTTP NTLM checks")
    g.add_argument("--relayable-only", action="store_true", help="table shows only relay targets")
    g.add_argument("--smb-port", type=int, default=445)
    p.set_defaults(timeout=4.0, concurrency=32)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
