---
name: remmap-bgp-audit
description: Audit FRR, BIRD, Cisco IOS/NX-OS, Arista EOS, and Juniper Junos BGP configurations and RPKI/ROA JSON snapshots offline for route-leak, RPKI, GTSM, auth, and bogon risks.
---

# remmap-bgp-audit

Zero-dependency Python 3.9+ offline BGP and RPKI/ROA security auditor.

## When to use

- Reviewing BGP router configurations (FRR, Quagga, BIRD, Cisco IOS/IOS-XE/NX-OS, Arista EOS, Juniper Junos) or RPKI ROA JSON snapshots.
- Verifying RFC 7454, RFC 8212, RFC 8326, RFC 9234, and RFC 9319 routing security controls before pushing network changes.
- Gating network infrastructure pull requests with SARIF 2.1.0, AWS Security Hub ASFF, and baselines.
- Auditing BGP configurations inside an AI agent via the offline read-only stdio MCP server (`remmap-bgp-audit --mcp`).

## Commands

```bash
remmap-bgp-audit audit routers/ --fail-on warning
remmap-bgp-audit audit routers/ --format sarif --output bgp-audit.sarif
remmap-bgp-audit audit routers/ --format asff --output bgp-audit.asff.json
remmap-bgp-audit list-rules
remmap-bgp-audit --mcp
```

## Inline suppression

Add `! remmap-bgp-audit: ignore BGP021` (FRR/Cisco/Arista) or `# remmap-bgp-audit: ignore BGP021` (BIRD/Junos) on the finding line or immediately above it.
