"""Deterministic BGP and RPKI/ROA security rules (BGP001-BGP024)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List

SEVERITY_ORDER: Dict[str, int] = {"info": 1, "warning": 2, "error": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    cwe: str
    description: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    evidence: str = ""
    remediation: str = ""
    fingerprint: str = field(default="")


RULES_LIST: List[Rule] = [
    Rule(
        id="BGP001",
        title="eBGP neighbor missing maximum-prefix limit",
        severity="error",
        category="session",
        cwe="CWE-770",
        description="eBGP peer lacks a maximum-prefix limit, exposing router memory and RIB stability to route-leak floods (RFC 7454).",
        remediation="Configure a conservative 'maximum-prefix <limit>' (or BIRD 'import limit' / Junos 'prefix-limit') on every eBGP session.",
    ),
    Rule(
        id="BGP002",
        title="eBGP neighbor missing inbound prefix/route filter",
        severity="error",
        category="policy",
        cwe="CWE-284",
        description="eBGP neighbor has no inbound prefix-list, route-map, or import filter, allowing arbitrary route injection.",
        remediation="Attach an explicit inbound prefix-list/route-map or import policy to every eBGP peer (RFC 8212).",
    ),
    Rule(
        id="BGP003",
        title="eBGP neighbor missing outbound prefix/route filter",
        severity="error",
        category="policy",
        cwe="CWE-284",
        description="eBGP neighbor has no outbound prefix-list, route-map, or export filter, risking accidental route leaks.",
        remediation="Attach an explicit outbound prefix-list/route-map or export policy to every eBGP peer (RFC 8212).",
    ),
    Rule(
        id="BGP004",
        title="eBGP neighbor missing RFC 9234 BGP role",
        severity="warning",
        category="policy",
        cwe="CWE-284",
        description="eBGP peer does not declare an RFC 9234 BGP role (provider, customer, peer, rs, rs-client) for OTC route-leak prevention.",
        remediation="Configure 'local-role <role>' / 'bgp role' on eBGP sessions to enforce RFC 9234 Only-To-Customer (OTC) leak protection.",
    ),
    Rule(
        id="BGP005",
        title="Missing RPKI / RTR origin validation",
        severity="error",
        category="rpki",
        cwe="CWE-345",
        description="BGP configuration has no RPKI/RTR validation block or ROA check, leaving routing vulnerable to origin hijacks (RFC 6811).",
        remediation="Configure RPKI/RTR validation ('rpki', 'bgp rpki server', Junos 'validation', or BIRD 'protocol rpki' + 'roa_check').",
    ),
    Rule(
        id="BGP006",
        title="RPKI invalid routes not explicitly rejected",
        severity="warning",
        category="rpki",
        cwe="CWE-345",
        description="RPKI is configured, but no policy explicitly drops/rejects RPKI-invalid routes.",
        remediation="Deny RPKI-invalid prefixes in inbound eBGP policy (e.g., 'match rpki invalid' deny or 'if roa_check(...) == ROA_INVALID then reject').",
    ),
    Rule(
        id="BGP007",
        title="eBGP neighbor missing GTSM / TTL security",
        severity="warning",
        category="session",
        cwe="CWE-306",
        description="eBGP session lacks Generalized TTL Security Mechanism (RFC 5082, 'ttl-security hops 1' / 'ttl security on').",
        remediation="Enable 'ttl-security hops 1' (or appropriate hop count) on directly connected eBGP peers to block off-path TCP resets.",
    ),
    Rule(
        id="BGP008",
        title="eBGP neighbor missing TCP-AO or MD5 authentication",
        severity="warning",
        category="auth",
        cwe="CWE-306",
        description="eBGP peer lacks TCP-AO or TCP-MD5 session authentication.",
        remediation="Configure TCP-AO (preferred, RFC 5925) or strong TCP-MD5 ('password' / 'authentication-key') on eBGP sessions.",
    ),
    Rule(
        id="BGP009",
        title="Weak or plaintext BGP neighbor password",
        severity="info",
        category="auth",
        cwe="CWE-521",
        description="BGP neighbor authentication uses a short (<12 chars), default, or cleartext ('password 0') secret.",
        remediation="Use a high-entropy 20+ character secret stored encrypted/hashed or migrate to TCP-AO keychains.",
    ),
    Rule(
        id="BGP010",
        title="Private or reserved ASN on eBGP peer without remove-private-as",
        severity="error",
        category="bogon",
        cwe="CWE-200",
        description="Public BGP router peers with or leaks private/reserved ASN (64512-65534, 4200000000-4294967294, 0, 23456, 65535) without 'remove-private-as'.",
        remediation="Enable 'remove-private-as' on eBGP sessions or filter private/bogon ASNs from announcements.",
    ),
    Rule(
        id="BGP011",
        title="Bogon or RFC 1918 prefix advertised in BGP",
        severity="error",
        category="bogon",
        cwe="CWE-200",
        description="BGP 'network' statement or outbound permit rule advertises an RFC 1918, CGNAT, loopback, link-local, or documentation prefix.",
        remediation="Remove bogon/private prefixes from BGP announcements and apply strict outbound prefix-lists.",
    ),
    Rule(
        id="BGP012",
        title="RFC 8212 ebgp-requires-policy disabled",
        severity="error",
        category="policy",
        cwe="CWE-284",
        description="'no bgp ebgp-requires-policy' disables RFC 8212 default-deny on eBGP sessions, permitting unfiltered route leaks.",
        remediation="Remove 'no bgp ebgp-requires-policy' and enforce explicit inbound/outbound policies on all eBGP peers.",
    ),
    Rule(
        id="BGP013",
        title="Unguarded default-originate on eBGP neighbor",
        severity="error",
        category="policy",
        cwe="CWE-284",
        description="'default-originate' is enabled on an eBGP neighbor without a conditional route-map, risking blackholing traffic.",
        remediation="Remove 'default-originate' or gate it with a strict conditional 'route-map'.",
    ),
    Rule(
        id="BGP014",
        title="allowas-in enabled on eBGP neighbor",
        severity="warning",
        category="policy",
        cwe="CWE-835",
        description="'allowas-in' relaxes BGP AS_PATH loop detection and can cause routing loops if misapplied.",
        remediation="Remove 'allowas-in' unless required for specific multi-homed VPN topologies, and scope it tightly.",
    ),
    Rule(
        id="BGP015",
        title="as-override or disable-connected-check enabled",
        severity="warning",
        category="policy",
        cwe="CWE-284",
        description="'as-override' or 'disable-connected-check' weakens standard eBGP adjacency or AS_PATH integrity checks.",
        remediation="Remove 'as-override' / 'disable-connected-check' or document and pair with strict GTSM and prefix filters.",
    ),
    Rule(
        id="BGP016",
        title="soft-reconfiguration inbound enabled",
        severity="warning",
        category="policy",
        cwe="CWE-770",
        description="'soft-reconfiguration inbound' stores an unfiltered Adj-RIB-In copy in memory; modern routers should use RFC 2918 Route Refresh.",
        remediation="Remove 'soft-reconfiguration inbound' and rely on BGP Route Refresh capability.",
    ),
    Rule(
        id="BGP017",
        title="Unauthenticated plaintext RPKI RTR transport (TCP 323)",
        severity="warning",
        category="rpki",
        cwe="CWE-319",
        description="RPKI RTR cache connection uses unencrypted TCP (port 323) without SSH or TLS transport protection.",
        remediation="Use RTR-over-SSH or RTR-over-TLS (RFC 8210), or isolate the RTR validator on a dedicated management VRF.",
    ),
    Rule(
        id="BGP018",
        title="Overly permissive RPKI ROA maxLength (RFC 9319)",
        severity="warning",
        category="rpki",
        cwe="CWE-284",
        description="ROA entry sets maxLength far wider than the announced prefix length (RFC 9319), enabling forged-origin sub-prefix hijacks.",
        remediation="Set ROA maxLength equal to the exact announced prefix length (minimal ROAs per RFC 9319).",
    ),
    Rule(
        id="BGP019",
        title="Bogon prefix or private ASN in RPKI ROA snapshot",
        severity="error",
        category="rpki",
        cwe="CWE-20",
        description="ROA snapshot contains a private/reserved ASN or an RFC 1918/bogon prefix.",
        remediation="Remove bogon prefixes and private ASNs from ROA definitions before publishing to RIR/RPKI.",
    ),
    Rule(
        id="BGP020",
        title="BGP neighbor change logging missing or disabled",
        severity="warning",
        category="resilience",
        cwe="CWE-778",
        description="BGP configuration omits or disables 'bgp log-neighbor-changes', impeding flap detection and incident forensics.",
        remediation="Enable 'bgp log-neighbor-changes' (or equivalent Junos/BIRD BGP state logging).",
    ),
    Rule(
        id="BGP021",
        title="Missing BFD fast failover on eBGP peer",
        severity="info",
        category="resilience",
        cwe="CWE-693",
        description="eBGP peer does not enable BFD ('bfd' / 'fall-over bfd' / 'bfd-liveness-detection') for sub-second link failure detection.",
        remediation="Enable BFD on directly connected eBGP sessions where supported by the peer.",
    ),
    Rule(
        id="BGP022",
        title="Missing BGP graceful shutdown / RFC 8326 hygiene",
        severity="info",
        category="resilience",
        cwe="CWE-693",
        description="BGP configuration does not reference RFC 8326 graceful shutdown ('graceful-shutdown' or well-known community 65535:0).",
        remediation="Support RFC 8326 GRACEFUL_SHUTDOWN (65535:0) in inbound policy to drain traffic cleanly during maintenance.",
    ),
    Rule(
        id="BGP023",
        title="Overly broad permit-any BGP prefix-list or route-map",
        severity="warning",
        category="policy",
        cwe="CWE-284",
        description="Prefix-list or route-map permits '0.0.0.0/0 le 32', '::/0 le 128', or an empty 'permit' stanza with no match clause.",
        remediation="Restrict prefix-lists to explicit RIR-allocated prefixes and sane mask bounds (IPv4 /8-/24, IPv6 /12-/48).",
    ),
    Rule(
        id="BGP024",
        title="Unfiltered route redistribution into BGP",
        severity="warning",
        category="policy",
        cwe="CWE-284",
        description="'redistribute connected/static/ospf/isis' injects routes into BGP without a 'route-map' filter.",
        remediation="Attach a strict 'route-map' to every 'redistribute' statement or advertise explicit 'network' prefixes instead.",
    ),
]

RULES: Dict[str, Rule] = {r.id: r for r in RULES_LIST}
