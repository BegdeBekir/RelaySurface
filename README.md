# RelaySurface

[![CI](https://github.com/BegdeBekir/RelaySurface/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/RelaySurface/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Map where a captured or coerced NTLM authentication can be relayed: SMB without required signing, DC LDAP without signing, LDAPS without channel binding, and HTTP(S) endpoints that accept NTLM — AD CS Web Enrollment, Exchange, SharePoint, SSRS.**

NTLM relay needs two things: a way to get a victim to authenticate (coercion, LLMNR / NBT-NS / mDNS poisoning,
WPAD, mitm6) and a target that does not bind the authentication to the session. RelaySurface maps the second half
for a whole network in one run, so the report can say exactly which hosts and services turn a single poisoned
response into code execution or domain compromise:

* **SMB** without required signing — admin relay is remote code execution.
* **DC LDAP** without signing and **LDAPS** without channel binding — RBCD, shadow credentials, new computers,
  ACL changes.
* **HTTP(S)** endpoints that accept NTLM: AD CS Web Enrollment (`/certsrv/` — ESC8), Exchange (EWS, Autodiscover,
  ActiveSync, OWA, RPC over HTTP), SharePoint / IIS (`/_vti_bin/`), Reporting Services and site roots. Over plain
  HTTP they are always relayable; over HTTPS Extended Protection decides, which cannot be verified without an
  account, so they are flagged "check EPA".

Everything is read-only: SMB negotiate, an anonymous rootDSE, binds that fail on purpose (the same inference as
LDAPAudit) and NTLM NEGOTIATE / CHALLENGE exchanges over HTTP. SMB, NTLM and LDAP are built in; no third-party
package.

Step **19** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `relay-smb-signing` | high / medium | SMB signing not required (high on a DC) |
| `relay-ldap-signing` | high | DC accepts unsigned LDAP binds |
| `relay-ldaps-channel-binding` | medium | DC does not enforce LDAPS channel binding |
| `relay-http-ntlm` | high / medium | NTLM over plain HTTP (high for /certsrv/ — ESC8) |
| `relay-https-ntlm` | low | NTLM over HTTPS — verify Extended Protection |

## How it works

* **SMB** — one negotiate per dialect (SMB 2.0.2 … 3.1.1), falling back to an SMB1 negotiate; the server's security
  mode says whether signing is required.
* **LDAP** — hosts whose anonymous rootDSE has a naming context are treated as DCs. Signing and channel binding are
  inferred from deliberately failing binds with a random user (or measured with `-u`): see LDAPAudit for details.
* **HTTP** — for each open port in `--http-ports`, an NTLM NEGOTIATE in the Authorization header of a request to
  each known path; a CHALLENGE in `WWW-Authenticate` means the endpoint accepts NTLM.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/RelaySurface
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/RelaySurface/releases/latest) and `pip install` it. Without installing: `python -m relaysurface …` from a checkout.

## Usage

```bash
# a subnet
relaysurface 10.0.0.0/24

# hosts from PortProbe, extra web ports, relay targets only
relaysurface --from scan.json --http-ports 80,443,8080,8443 --relayable-only -o relay.json

# measured LDAP results
relaysurface 10.0.0.10 -u alice -p 'Summer2026!' -d CORP
```

Example output (from the [test lab](#tested-against)):

```text
HOST         SERVICE  PORT  RELAY TARGET  DETAIL
-----------  -------  ----  ------------  ------------------------------------------------------------
10.77.0.10   SMB      445   no            signing required (SMB 2.0.2/2.1/3.0/3.0.2/3.1.1)
10.77.0.10   LDAP     389   yes           DC dc01.lab.local: signing not required (inferred from the …
10.77.0.10   LDAPS    636   yes           channel binding not required (bind without a channel-bindin…
10.77.0.20   SMB      445   yes           signing not required (SMB 2.0.2/2.1/3.0/3.0.2/3.1.1)
10.77.0.21   SMB      445   no            signing required (SMB 3.1.1)
10.77.0.100  HTTP     80    yes           NTLM on http://10.77.0.100:80/certsrv/ (AD CS Web Enrollmen…

SEVERITY  TARGET          FINDING
--------  --------------  -------------------------------------------------
HIGH      10.77.0.10:389  NTLM can be relayed to LDAP on DC dc01.lab.local
HIGH      10.77.0.100:80  HTTP endpoints accept NTLM without TLS
MEDIUM    10.77.0.10:636  NTLM can be relayed to LDAPS on DC dc01.lab.local
MEDIUM    10.77.0.20:445  SMB signing not required
```

### Tool options

| Option | Meaning |
|---|---|
| `--http-ports LIST` | HTTP(S) ports to test (default 80,443) |
| `--tls-ports LIST` | extra ports that speak TLS (443, 8443, 4443, 9443 are assumed) |
| `--no-smb / --no-ldap / --no-http` | skip a check family |
| `--relayable-only` | table shows only relay targets |
| `-u / -p / -d / -H` | optional account: LDAP results become measured instead of inferred |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 80,443,445,389,8080 -o scan.json
relaysurface --from scan.json --relayable-only -o relay.json
coercionsurface --from scan.json; nameresaudit 10.0.0.0/24   # the sources
```

## Safety

Read-only: negotiate and challenge exchanges and binds that fail by design. No authentication is relayed and no credential is sent (unless -u is given for the LDAP measurement).

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested against the lab DC (SMB signing required, LDAP signing and channel binding not), the SMB1 file server without signing, the SMB3 file server with signing, and a /certsrv/ stub answering NTLM over HTTP.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | **RelaySurface** | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis / MongoDB / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |

## License

MIT — see [LICENSE](LICENSE).
