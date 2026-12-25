"""Offline BGP & RPKI/ROA security audit engine for FRR, BIRD, Cisco IOS/NX-OS, Arista EOS, Junos, and ROA JSON."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .rules import Finding, RULES

IGNORE_RE = re.compile(
    r"(?:!|#|//)\s*remmap-bgp-audit:\s*ignore\s+([A-Za-z0-9_,\s-]+)",
    re.IGNORECASE,
)

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "build"}

WEAK_PASSWORDS = {"cisco", "bgp", "bgp123", "password", "admin", "secret", "test", "123456", "default", "router"}

_BOGON_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_BOGON_V6 = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("ff00::/8"),
)


def is_private_or_reserved_asn(asn: int) -> bool:
    if asn in (0, 23456, 65535, 4294967295):
        return True
    if 64496 <= asn <= 65534:
        return True
    if 4200000000 <= asn <= 4294967294:
        return True
    return False


def is_bogon_prefix(prefix_str: str) -> bool:
    try:
        net = ipaddress.ip_network(prefix_str.strip(), strict=False)
    except ValueError:
        return False
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.subnet_of(b) or b.subnet_of(net) for b in _BOGON_V4 if net.prefixlen >= 8 or net == b)
    return any(net.subnet_of(b) for b in _BOGON_V6)


def _fingerprint(rule_id: str, file_path: str, line: int, message: str) -> str:
    raw = f"{rule_id}|{file_path}|{line}|{message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str = "",
) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=rule.severity,
        category=rule.category,
        file=file_path,
        line=line,
        message=message,
        evidence=evidence[:240],
        remediation=rule.remediation,
        fingerprint=_fingerprint(rule_id, file_path, line, message),
    )


def _extract_inline_ignores(lines: Sequence[str]) -> Dict[int, Set[str]]:
    ignores: Dict[int, Set[str]] = {}
    for idx, line in enumerate(lines, start=1):
        m = IGNORE_RE.search(line)
        if m:
            rules = {tok.strip().upper() for tok in re.split(r"[,\s]+", m.group(1)) if tok.strip()}
            ignores.setdefault(idx, set()).update(rules)
            ignores.setdefault(idx + 1, set()).update(rules)
    return ignores


def detect_platform(path: Path, text: str) -> str:
    suffix = path.suffix.lower()
    if suffix == ".json":
        return "rpki_json"
    if re.search(r"^\s*protocol\s+bgp\b", text, re.MULTILINE):
        return "bird"
    if re.search(r"(^\s*set\s+protocols\s+bgp\b|^\s*protocols\s*\{[\s\S]*?\bbgp\s*\{)", text, re.MULTILINE):
        return "junos"
    if re.search(r"^\s*router\s+bgp\s+\d+", text, re.MULTILINE):
        return "ios_frr"
    if re.search(r'"(?:roas|vrps|rpki_caches)"', text):
        return "rpki_json"
    return "unknown"


@dataclass
class PeerState:
    peer_id: str
    line: int
    remote_as: Optional[int] = None
    is_ebgp: bool = True
    has_max_prefix: bool = False
    has_in_filter: bool = False
    has_out_filter: bool = False
    has_role: bool = False
    has_gtsm: bool = False
    has_auth: bool = False
    has_bfd: bool = False
    has_remove_private_as: bool = False
    peer_group: Optional[str] = None
    lines: List[Tuple[int, str]] = field(default_factory=list)


def _audit_ios_frr(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()

    local_asn: Optional[int] = None
    bgp_line = 1
    in_bgp = False
    in_rpki = False
    has_rpki = False
    has_rpki_invalid_deny = False
    has_log_changes = False
    explicit_no_log_changes_line = 0
    has_graceful_shutdown = False
    peers: Dict[str, PeerState] = {}
    peer_groups: Dict[str, PeerState] = {}

    in_routemap = False
    rm_name = ""
    rm_line = 1
    rm_action = ""
    rm_has_match = False

    def _flush_routemap() -> None:
        nonlocal in_routemap, rm_has_match
        if in_routemap and rm_action == "permit" and not rm_has_match:
            findings.append(
                _make_finding(
                    "BGP023",
                    file_path,
                    rm_line,
                    f"Route-map '{rm_name}' has an unconditional 'permit' stanza with no match clause.",
                    evidence=f"route-map {rm_name} permit",
                )
            )
        in_routemap = False
        rm_has_match = False

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("!") or stripped.startswith("#"):
            if stripped == "!":
                _flush_routemap()
                in_rpki = False
            continue
        low = stripped.lower()

        m_bgp = re.match(r"^router\s+bgp\s+(\d+)", low)
        if m_bgp:
            _flush_routemap()
            in_bgp = True
            in_rpki = False
            bgp_line = lineno
            local_asn = int(m_bgp.group(1))
            continue

        if re.match(r"^rpki\b", low) or re.search(r"\bbgp\s+rpki\s+server\b", low):
            _flush_routemap()
            has_rpki = True
            in_rpki = True
            if re.search(r"\btcp\b.*\b323\b", low) or (re.search(r"\brpki\s+cache\b", low) and "ssh" not in low and "tls" not in low):
                findings.append(
                    _make_finding(
                        "BGP017",
                        file_path,
                        lineno,
                        "RPKI RTR cache uses unauthenticated plaintext TCP transport (port 323).",
                        evidence=stripped,
                    )
                )
            continue

        if in_rpki:
            if re.match(r"^rpki\s+cache\b", low) or re.match(r"^cache\b", low):
                if "ssh" not in low and "tls" not in low:
                    findings.append(
                        _make_finding(
                            "BGP017",
                            file_path,
                            lineno,
                            "RPKI RTR cache connection uses plaintext TCP without SSH/TLS protection.",
                            evidence=stripped,
                        )
                    )
            elif not raw[0].isspace() and low != "exit":
                in_rpki = False

        m_rm = re.match(r"^route-map\s+(\S+)\s+(permit|deny)\b", low)
        if m_rm:
            _flush_routemap()
            in_bgp = False
            in_routemap = True
            rm_name = m_rm.group(1)
            rm_action = m_rm.group(2)
            rm_line = lineno
            rm_has_match = False
            continue

        if in_routemap:
            if low.startswith("match "):
                rm_has_match = True
                if "rpki invalid" in low and rm_action == "deny":
                    has_rpki_invalid_deny = True
                if "65535:0" in low or "graceful-shutdown" in low:
                    has_graceful_shutdown = True
            elif low.startswith("set ") and ("65535:0" in low or "graceful-shutdown" in low):
                has_graceful_shutdown = True
            elif not raw[0].isspace() and low != "exit":
                _flush_routemap()

        m_pl = re.match(r"^(?:ip|ipv6)\s+prefix-list\s+(\S+)\s+(?:seq\s+\d+\s+)?(permit|deny)\s+(\S+)(.*)", low)
        if m_pl:
            pl_name, pl_act, pl_pfx, pl_rest = m_pl.group(1), m_pl.group(2), m_pl.group(3), m_pl.group(4)
            if pl_act == "permit":
                if (pl_pfx == "0.0.0.0/0" and re.search(r"\ble\s+32\b", pl_rest)) or (
                    pl_pfx == "::/0" and re.search(r"\ble\s+128\b", pl_rest)
                ) or pl_pfx == "any":
                    findings.append(
                        _make_finding(
                            "BGP023",
                            file_path,
                            lineno,
                            f"Prefix-list '{pl_name}' permits overly broad '{pl_pfx} {pl_rest.strip()}' (equivalent to permit any).",
                            evidence=stripped,
                        )
                    )
                elif pl_pfx not in ("0.0.0.0/0", "::/0") and is_bogon_prefix(pl_pfx):
                    findings.append(
                        _make_finding(
                            "BGP011",
                            file_path,
                            lineno,
                            f"Prefix-list '{pl_name}' permits bogon/RFC 1918 prefix '{pl_pfx}'.",
                            evidence=stripped,
                        )
                    )
            continue

        if "65535:0" in low or "graceful-shutdown" in low:
            has_graceful_shutdown = True

        if not in_bgp:
            continue

        if re.search(r"\bno\s+bgp\s+ebgp-requires-policy\b", low):
            findings.append(
                _make_finding(
                    "BGP012",
                    file_path,
                    lineno,
                    "RFC 8212 default-deny is disabled via 'no bgp ebgp-requires-policy'.",
                    evidence=stripped,
                )
            )
            continue

        if re.search(r"\bno\s+bgp\s+log-neighbor-changes\b", low):
            explicit_no_log_changes_line = lineno
            continue
        if re.search(r"\bbgp\s+log-neighbor-changes\b", low):
            has_log_changes = True
            continue
        if re.search(r"\bbgp\s+graceful-shutdown\b", low):
            has_graceful_shutdown = True
            continue

        m_net = re.match(r"^network\s+(\S+)", low)
        if m_net:
            pfx = m_net.group(1)
            if "/" in pfx and is_bogon_prefix(pfx):
                findings.append(
                    _make_finding(
                        "BGP011",
                        file_path,
                        lineno,
                        f"BGP 'network' statement advertises bogon/RFC 1918 prefix '{pfx}'.",
                        evidence=stripped,
                    )
                )
            continue

        m_red = re.match(r"^redistribute\s+(connected|static|ospf|ospf6|isis|rip|eigrp)\b(.*)", low)
        if m_red:
            if "route-map" not in m_red.group(2):
                findings.append(
                    _make_finding(
                        "BGP024",
                        file_path,
                        lineno,
                        f"BGP redistributes '{m_red.group(1)}' without a 'route-map' filter.",
                        evidence=stripped,
                    )
                )
            continue

        m_nbr = re.match(r"^neighbor\s+(\S+)\s+(.+)$", stripped, re.IGNORECASE)
        if m_nbr:
            nid = m_nbr.group(1)
            rest = m_nbr.group(2).strip()
            rest_low = rest.lower()

            if rest_low == "peer-group":
                peer_groups.setdefault(nid, PeerState(peer_id=nid, line=lineno))
                continue

            target_map = peer_groups if nid in peer_groups else peers
            st = target_map.setdefault(nid, PeerState(peer_id=nid, line=lineno))
            st.lines.append((lineno, rest))

            m_pg = re.match(r"^peer-group\s+(\S+)", rest, re.IGNORECASE)
            if m_pg:
                st.peer_group = m_pg.group(1)

            m_ras = re.match(r"^remote-as\s+(\S+)", rest_low)
            if m_ras:
                ras_tok = m_ras.group(1)
                if ras_tok.isdigit():
                    st.remote_as = int(ras_tok)
                    if local_asn is not None and st.remote_as == local_asn:
                        st.is_ebgp = False
                    else:
                        st.is_ebgp = True
                elif ras_tok == "internal":
                    st.is_ebgp = False
                elif ras_tok == "external":
                    st.is_ebgp = True

            if "maximum-prefix" in rest_low:
                st.has_max_prefix = True
            if re.search(r"\b(prefix-list|route-map|filter-list|distribute-list)\s+\S+\s+in\b", rest_low):
                st.has_in_filter = True
            if re.search(r"\b(prefix-list|route-map|filter-list|distribute-list)\s+\S+\s+out\b", rest_low):
                st.has_out_filter = True
            if re.search(r"\b(local-role|bgp\s+role)\b", rest_low):
                st.has_role = True
            if "ttl-security" in rest_low:
                st.has_gtsm = True
            if re.search(r"\b(password|ao\b|authentication-key)\b", rest_low):
                st.has_auth = True
                m_pw = re.match(r"^password\s+(?:(0|7)\s+)?(\S+)", rest)
                if m_pw:
                    enc_type, pw_val = m_pw.group(1), m_pw.group(2)
                    if enc_type == "0" or pw_val.lower() in WEAK_PASSWORDS or (enc_type is None and len(pw_val) < 12):
                        findings.append(
                            _make_finding(
                                "BGP009",
                                file_path,
                                lineno,
                                f"BGP neighbor '{nid}' uses a weak, default, or cleartext password.",
                                evidence=f"neighbor {nid} password [redacted]",
                            )
                        )
            if "bfd" in rest_low:
                st.has_bfd = True
            if "remove-private-as" in rest_low:
                st.has_remove_private_as = True
            if re.match(r"^default-originate\b", rest_low) and "route-map" not in rest_low:
                findings.append(
                    _make_finding(
                        "BGP013",
                        file_path,
                        lineno,
                        f"BGP neighbor '{nid}' enables 'default-originate' without a conditional 'route-map'.",
                        evidence=stripped,
                    )
                )
            if re.match(r"^allowas-in\b", rest_low):
                findings.append(
                    _make_finding(
                        "BGP014",
                        file_path,
                        lineno,
                        f"BGP neighbor '{nid}' enables 'allowas-in', weakening AS_PATH loop prevention.",
                        evidence=stripped,
                    )
                )
            if re.match(r"^(?:as-override|disable-connected-check)\b", rest_low):
                findings.append(
                    _make_finding(
                        "BGP015",
                        file_path,
                        lineno,
                        f"BGP neighbor '{nid}' enables '{rest_low.split()[0]}', relaxing standard eBGP safeguards.",
                        evidence=stripped,
                    )
                )
            if "soft-reconfiguration inbound" in rest_low:
                findings.append(
                    _make_finding(
                        "BGP016",
                        file_path,
                        lineno,
                        f"BGP neighbor '{nid}' enables 'soft-reconfiguration inbound' instead of RFC 2918 Route Refresh.",
                        evidence=stripped,
                    )
                )

    _flush_routemap()

    for p in peers.values():
        if p.peer_group and p.peer_group in peer_groups:
            pg = peer_groups[p.peer_group]
            p.has_max_prefix = p.has_max_prefix or pg.has_max_prefix
            p.has_in_filter = p.has_in_filter or pg.has_in_filter
            p.has_out_filter = p.has_out_filter or pg.has_out_filter
            p.has_role = p.has_role or pg.has_role
            p.has_gtsm = p.has_gtsm or pg.has_gtsm
            p.has_auth = p.has_auth or pg.has_auth
            p.has_bfd = p.has_bfd or pg.has_bfd
            p.has_remove_private_as = p.has_remove_private_as or pg.has_remove_private_as
            if p.remote_as is None and pg.remote_as is not None:
                p.remote_as = pg.remote_as
                p.is_ebgp = pg.is_ebgp

    ebgp_peers = [p for p in peers.values() if p.is_ebgp]
    for p in ebgp_peers:
        if not p.has_max_prefix:
            findings.append(_make_finding("BGP001", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing 'maximum-prefix'."))
        if not p.has_in_filter:
            findings.append(_make_finding("BGP002", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing an inbound prefix-list/route-map."))
        if not p.has_out_filter:
            findings.append(_make_finding("BGP003", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing an outbound prefix-list/route-map."))
        if not p.has_role:
            findings.append(_make_finding("BGP004", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing RFC 9234 'local-role' / BGP role."))
        if not p.has_gtsm:
            findings.append(_make_finding("BGP007", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing GTSM ('ttl-security hops 1')."))
        if not p.has_auth:
            findings.append(_make_finding("BGP008", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing TCP-AO or MD5 authentication."))
        if not p.has_bfd:
            findings.append(_make_finding("BGP021", file_path, p.line, f"eBGP neighbor '{p.peer_id}' is missing BFD fast failover."))
        if p.remote_as is not None and is_private_or_reserved_asn(p.remote_as) and not p.has_remove_private_as:
            findings.append(
                _make_finding(
                    "BGP010",
                    file_path,
                    p.line,
                    f"eBGP neighbor '{p.peer_id}' uses private/reserved ASN {p.remote_as} without 'remove-private-as'.",
                    evidence=f"remote-as {p.remote_as}",
                )
            )

    if local_asn is not None and ebgp_peers:
        if not has_rpki:
            findings.append(_make_finding("BGP005", file_path, bgp_line, "BGP router has eBGP peers but no RPKI/RTR origin validation configured."))
        elif not has_rpki_invalid_deny:
            findings.append(_make_finding("BGP006", file_path, bgp_line, "RPKI is configured, but no route-map denies 'match rpki invalid' routes."))
        if explicit_no_log_changes_line or not has_log_changes:
            findings.append(
                _make_finding(
                    "BGP020",
                    file_path,
                    explicit_no_log_changes_line or bgp_line,
                    "BGP router does not enable 'bgp log-neighbor-changes'.",
                )
            )
        if not has_graceful_shutdown:
            findings.append(
                _make_finding(
                    "BGP022",
                    file_path,
                    bgp_line,
                    "BGP configuration lacks RFC 8326 graceful shutdown support ('graceful-shutdown' or 65535:0).",
                )
            )

    return findings


def _audit_bird(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    low_all = text.lower()
    has_rpki = bool(re.search(r"\bprotocol\s+rpki\b", low_all) or "roa_check" in low_all)
    has_rpki_invalid_reject = bool(re.search(r"roa_check\s*\([^)]*\)\s*==\s*roa_invalid[\s\S]{0,60}reject", low_all))
    has_graceful_shutdown = "65535, 0" in low_all or "65535:0" in low_all or "graceful_shutdown" in low_all or "graceful shutdown" in low_all
    has_log = bool(re.search(r"\blog\s+", low_all))

    for m_rpki in re.finditer(r"protocol\s+rpki\b([^{]*)\{([\s\S]*?)\n\}", text, re.IGNORECASE):
        block = m_rpki.group(2).lower()
        line = text[: m_rpki.start()].count("\n") + 1
        if "transport tcp" in block or ("port 323" in block and "transport ssh" not in block and "transport tls" not in block):
            findings.append(
                _make_finding(
                    "BGP017",
                    file_path,
                    line,
                    "BIRD protocol rpki uses unencrypted TCP transport (port 323) without SSH/TLS.",
                    evidence="protocol rpki { transport tcp; }",
                )
            )

    bgp_blocks = list(re.finditer(r"protocol\s+bgp\s+(\S+)[^{]*\{([\s\S]*?)\n\}", text, re.IGNORECASE))
    ebgp_count = 0
    for m in bgp_blocks:
        name = m.group(1)
        body = m.group(2)
        body_low = body.lower()
        line = text[: m.start()].count("\n") + 1

        m_loc = re.search(r"\blocal\b[^;]*\bas\s+(\d+)", body_low)
        m_nbr = re.search(r"\bneighbor\b[^;]*\bas\s+(\d+)", body_low)
        if m_loc and m_nbr and m_loc.group(1) == m_nbr.group(1):
            continue
        ebgp_count += 1

        if not re.search(r"\bimport\s+limit\b", body_low):
            findings.append(_make_finding("BGP001", file_path, line, f"BIRD eBGP session '{name}' is missing 'import limit'."))
        if re.search(r"\bimport\s+all\s*;", body_low) or not re.search(r"\bimport\s+(?:filter|where)\b", body_low):
            findings.append(_make_finding("BGP002", file_path, line, f"BIRD eBGP session '{name}' lacks a restrictive inbound 'import filter'."))
        if re.search(r"\bexport\s+all\s*;", body_low) or not re.search(r"\bexport\s+(?:filter|where|none)\b", body_low):
            findings.append(_make_finding("BGP003", file_path, line, f"BIRD eBGP session '{name}' lacks a restrictive outbound 'export filter'."))
        if not re.search(r"\blocal\s+role\b", body_low):
            findings.append(_make_finding("BGP004", file_path, line, f"BIRD eBGP session '{name}' is missing RFC 9234 'local role'."))
        if not re.search(r"\bttl\s+security\s+on\b", body_low):
            findings.append(_make_finding("BGP007", file_path, line, f"BIRD eBGP session '{name}' is missing 'ttl security on'."))
        m_pw = re.search(r'\bpassword\s+"([^"]+)"', body)
        if not m_pw and "authentication" not in body_low:
            findings.append(_make_finding("BGP008", file_path, line, f"BIRD eBGP session '{name}' is missing TCP-AO or MD5 'password'."))
        elif m_pw and (len(m_pw.group(1)) < 12 or m_pw.group(1).lower() in WEAK_PASSWORDS):
            findings.append(_make_finding("BGP009", file_path, line, f"BIRD eBGP session '{name}' uses a weak or short password."))
        if not re.search(r"\bbfd\s+(?:on|graceful)\b", body_low):
            findings.append(_make_finding("BGP021", file_path, line, f"BIRD eBGP session '{name}' is missing 'bfd on'."))
        if m_nbr and is_private_or_reserved_asn(int(m_nbr.group(1))):
            findings.append(_make_finding("BGP010", file_path, line, f"BIRD eBGP session '{name}' peers with private/reserved ASN {m_nbr.group(1)}."))

    if ebgp_count > 0:
        if not has_rpki:
            findings.append(_make_finding("BGP005", file_path, 1, "BIRD config has eBGP sessions but no 'protocol rpki' or 'roa_check' validation."))
        elif not has_rpki_invalid_reject:
            findings.append(_make_finding("BGP006", file_path, 1, "BIRD RPKI is configured, but no filter rejects 'ROA_INVALID' routes."))
        if not has_log:
            findings.append(_make_finding("BGP020", file_path, 1, "BIRD config does not configure BGP state logging."))
        if not has_graceful_shutdown:
            findings.append(_make_finding("BGP022", file_path, 1, "BIRD config lacks RFC 8326 graceful shutdown community (65535, 0) handling."))

    return findings


def _audit_junos(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    low = text.lower()
    has_ebgp = bool(re.search(r"\btype\s+external\b", low) or re.search(r"\bpeer-as\s+\d+", low))
    if not has_ebgp:
        return findings

    if "prefix-limit" not in low:
        findings.append(_make_finding("BGP001", file_path, 1, "Junos eBGP group is missing 'prefix-limit' (maximum-prefix)."))
    if not re.search(r"\bimport\s+\S+", low):
        findings.append(_make_finding("BGP002", file_path, 1, "Junos eBGP group is missing an inbound 'import' policy."))
    if not re.search(r"\bexport\s+\S+", low):
        findings.append(_make_finding("BGP003", file_path, 1, "Junos eBGP group is missing an outbound 'export' policy."))
    if "bgp-role" not in low and "local-role" not in low:
        findings.append(_make_finding("BGP004", file_path, 1, "Junos eBGP group is missing RFC 9234 BGP role."))
    has_rpki = "validation" in low and ("group" in low or "session" in low or "rpki" in low)
    if not has_rpki:
        findings.append(_make_finding("BGP005", file_path, 1, "Junos config is missing RPKI 'routing-options validation' configuration."))
    elif "validation-state invalid" not in low:
        findings.append(_make_finding("BGP006", file_path, 1, "Junos RPKI is configured, but no policy rejects 'validation-state invalid'."))
    if "ttl-security" not in low and "ttl 1" not in low:
        findings.append(_make_finding("BGP007", file_path, 1, "Junos eBGP group is missing GTSM / TTL security."))
    if "authentication-key" not in low and "tcp-ao" not in low:
        findings.append(_make_finding("BGP008", file_path, 1, "Junos eBGP group is missing authentication-key or TCP-AO."))
    if "log-updown" not in low:
        findings.append(_make_finding("BGP020", file_path, 1, "Junos BGP config is missing 'log-updown'."))
    if "bfd-liveness-detection" not in low:
        findings.append(_make_finding("BGP021", file_path, 1, "Junos eBGP group is missing 'bfd-liveness-detection'."))
    if "65535:0" not in low and "graceful-shutdown" not in low:
        findings.append(_make_finding("BGP022", file_path, 1, "Junos BGP config lacks RFC 8326 graceful shutdown support."))

    return findings


def _audit_rpki_json(text: str, file_path: str) -> List[Finding]:
    findings: List[Finding] = []
    data = json.loads(text)
    if not isinstance(data, dict):
        return findings

    caches = data.get("rpki_caches") or data.get("caches") or []
    for idx, c in enumerate(caches, start=1):
        if not isinstance(c, dict):
            continue
        transport = str(c.get("transport", "tcp")).lower()
        port = int(c.get("port", 323))
        if transport in ("tcp", "plain", "plaintext") or (port == 323 and transport not in ("ssh", "tls")):
            findings.append(
                _make_finding(
                    "BGP017",
                    file_path,
                    idx,
                    f"RPKI RTR cache '{c.get('host', 'unknown')}:{port}' uses plaintext {transport} transport.",
                    evidence=json.dumps(c),
                )
            )

    roas = data.get("roas") or data.get("vrps") or []
    for idx, roa in enumerate(roas, start=1):
        if not isinstance(roa, dict):
            continue
        raw_asn = str(roa.get("asn", "")).upper().replace("AS", "").strip()
        prefix = str(roa.get("prefix", "")).strip()
        max_len = roa.get("maxLength") if "maxLength" in roa else roa.get("max_length")

        if raw_asn.isdigit():
            asn_int = int(raw_asn)
            if asn_int != 0 and is_private_or_reserved_asn(asn_int):
                findings.append(
                    _make_finding(
                        "BGP019",
                        file_path,
                        idx,
                        f"ROA entry for '{prefix}' references private/reserved ASN AS{asn_int}.",
                        evidence=json.dumps(roa),
                    )
                )

        if prefix:
            if is_bogon_prefix(prefix):
                findings.append(
                    _make_finding(
                        "BGP019",
                        file_path,
                        idx,
                        f"ROA entry references bogon/RFC 1918 prefix '{prefix}'.",
                        evidence=json.dumps(roa),
                    )
                )
            try:
                net = ipaddress.ip_network(prefix, strict=False)
                if max_len is not None:
                    ml = int(max_len)
                    is_v4 = isinstance(net, ipaddress.IPv4Network)
                    if (is_v4 and ml > 24) or (not is_v4 and ml > 48) or (ml - net.prefixlen > 4):
                        findings.append(
                            _make_finding(
                                "BGP018",
                                file_path,
                                idx,
                                f"ROA for '{prefix}' has overly permissive maxLength={ml} (prefixlen={net.prefixlen}, violates RFC 9319 minimal ROAs).",
                                evidence=json.dumps(roa),
                            )
                        )
            except ValueError:
                pass

    return findings


def load_baseline(path: str) -> Set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    return set()


def save_baseline(path: str, findings: Sequence[Finding]) -> None:
    payload = {
        "tool": "remmap-bgp-audit",
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _collect_files(paths: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            files.append(p)
        else:
            for root, dirs, filenames in os.walk(p):
                dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
                for fn in sorted(filenames):
                    fp = Path(root) / fn
                    if fp.suffix.lower() in (".conf", ".cfg", ".ios", ".eos", ".junos", ".frr", ".bird", ".json"):
                        files.append(fp)
    return files


def audit_text(
    text: str,
    file_path: str = "<memory>",
    platform: str = "auto",
    ignore_rules: Optional[Set[str]] = None,
) -> List[Finding]:
    lines = text.splitlines()
    inline_ignores = _extract_inline_ignores(lines)
    detected = platform if platform != "auto" else detect_platform(Path(file_path), text)
    raw_findings: List[Finding] = []

    if detected == "ios_frr":
        raw_findings.extend(_audit_ios_frr(text, file_path))
    elif detected == "bird":
        raw_findings.extend(_audit_bird(text, file_path))
    elif detected == "junos":
        raw_findings.extend(_audit_junos(text, file_path))
    elif detected == "rpki_json":
        raw_findings.extend(_audit_rpki_json(text, file_path))

    ignore_set = {r.upper() for r in (ignore_rules or set())}
    filtered: List[Finding] = []
    for f in raw_findings:
        if f.rule_id in ignore_set:
            continue
        if f.rule_id in inline_ignores.get(f.line, set()):
            continue
        filtered.append(f)
    return filtered


def audit_paths(
    paths: Sequence[str],
    *,
    platform: str = "auto",
    baseline_path: Optional[str] = None,
    ignore_rules: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    all_findings: List[Finding] = []
    files_scanned = 0

    for fp in _collect_files(paths):
        text = fp.read_text(encoding="utf-8", errors="replace")
        detected = platform if platform != "auto" else detect_platform(fp, text)
        if detected == "unknown":
            continue
        files_scanned += 1
        all_findings.extend(audit_text(text, file_path=str(fp), platform=detected, ignore_rules=ignore_rules))

    suppressed = 0
    if baseline_path:
        baseline = load_baseline(baseline_path)
        kept: List[Finding] = []
        for f in all_findings:
            if f.fingerprint in baseline:
                suppressed += 1
            else:
                kept.append(f)
        all_findings = kept

    return {
        "files_scanned": files_scanned,
        "findings": all_findings,
        "suppressed_by_baseline": suppressed,
    }
