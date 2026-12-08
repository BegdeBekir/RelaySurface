"""LDAP security posture of a domain controller, with or without an account: LDAP signing, cleartext simple binds,
LDAPS and channel binding (the bind-error inference also used by LdapRelayScan)."""
from __future__ import annotations

import os
import socket
import ssl

from . import _ldap as L


def _bogus() -> L.Creds:
    return L.Creds("pt" + os.urandom(4).hex(), os.urandom(8).hex() + "!A1", "")


def check_signing(host: str, creds: L.Creds, timeout: float) -> tuple[str, str]:
    """NTLM bind on 389 without signing. strongerAuthRequired = signing enforced."""
    use = creds if not creds.anonymous else _bogus()
    try:
        c = L.LDAP(host, 389, False, timeout)
    except OSError as e:
        return "unknown", str(e)
    try:
        c.bind_ntlm(use.user, use.password, use.domain, use.nthash, seal=False)
        return "not required", "unsigned NTLM bind accepted"
    except L.LDAPError as e:
        if e.code == 8:
            return "required", e.message.strip()
        if e.code == 49 and creds.anonymous:
            return "not required", "unsigned NTLM bind with a random user reached credential validation (invalidCredentials)"
        return "unknown", str(e)
    except (OSError, ValueError, IndexError, ConnectionError) as e:
        return "unknown", str(e)
    finally:
        c.close()


def check_simple(host: str, creds: L.Creds, timeout: float) -> tuple[str, str]:
    """Simple (cleartext) bind on 389."""
    if not creds.anonymous and creds.password:
        name = "%s@%s" % (creds.user, creds.domain) if "." in creds.domain else ("%s\\%s" % (creds.domain, creds.user) if creds.domain else creds.user)
        pw = creds.password
    else:
        name, pw = "pt%s@invalid.local" % os.urandom(4).hex(), os.urandom(8).hex()
    try:
        c = L.LDAP(host, 389, False, timeout)
    except OSError as e:
        return "unknown", str(e)
    try:
        c.bind_simple(name, pw)
        return "allowed", "cleartext simple bind succeeded"
    except L.LDAPError as e:
        if e.code in (8, 13):
            return "blocked", e.message.strip()
        if e.code == 49:
            return "allowed", "a cleartext simple bind reached credential validation (invalidCredentials)"
        return "unknown", str(e)
    except (OSError, ValueError, IndexError, ConnectionError) as e:
        return "unknown", str(e)
    finally:
        c.close()


def ldaps_info(host: str, timeout: float) -> dict:
    out = {"ldaps": False, "tls_version": "", "cert_subject": "", "cert_expires": ""}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 636), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            out["ldaps"] = True
            out["tls_version"] = t.version() or ""
            der = t.getpeercert(binary_form=True) or b""
            out["cert_der_len"] = len(der)
    except (OSError, ssl.SSLError):
        pass
    return out


def check_channel_binding(host: str, creds: L.Creds, timeout: float) -> tuple[str, str]:
    """NTLM bind over LDAPS without a channel-binding token. Error data 80090346 = CBT enforced."""
    use = creds if not creds.anonymous else _bogus()
    try:
        c = L.LDAP(host, 636, True, timeout)
    except (OSError, ssl.SSLError) as e:
        return "no LDAPS", str(e)
    try:
        c.bind_ntlm(use.user, use.password, use.domain, use.nthash, seal=False)
        return "not required", "NTLM bind over LDAPS without channel binding succeeded"
    except L.LDAPError as e:
        msg = e.message.lower()
        if "80090346" in msg:
            return "required", "SEC_E_BAD_BINDINGS (80090346)"
        if e.code == 49 and "52e" in msg:
            return "not required", "bind without a channel-binding token reached credential validation (data 52e)"
        return "unknown", str(e)
    except (OSError, ValueError, IndexError, ConnectionError) as e:
        return "unknown", str(e)
    finally:
        c.close()


def relay_posture(host: str, creds: L.Creds, timeout: float) -> dict:
    """{'signing', 'simple_bind', 'ldaps', 'channel_binding', 'evidence'} for one DC."""
    out = {"evidence": {}}
    out["simple_bind"], out["evidence"]["simple_bind"] = check_simple(host, creds, timeout)
    if creds.anonymous:
        out["signing"] = {"blocked": "required", "allowed": "not required"}.get(out["simple_bind"], "unknown")
        out["evidence"]["signing"] = "inferred from the simple-bind answer: " + out["evidence"]["simple_bind"]
    else:
        out["signing"], out["evidence"]["signing"] = check_signing(host, creds, timeout)
    tls = ldaps_info(host, timeout)
    out["ldaps"] = tls["tls_version"] if tls["ldaps"] else "no"
    out["channel_binding"] = ""
    if tls["ldaps"]:
        out["channel_binding"], out["evidence"]["channel_binding"] = check_channel_binding(host, creds, timeout)
    return out
