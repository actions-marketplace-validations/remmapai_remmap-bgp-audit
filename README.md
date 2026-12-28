> **Consolidated into flagship RemMap (`v0.11.0+`)**
>
> All rules (`BGP001-BGP024`) and detection logic from `remmap-bgp-audit` now live in the unified flagship CLI: **[remmapai/remmap](https://github.com/remmapai/remmap)** (`network` module).
>
> Install & run:
> ```bash
> pip install remmap
> remmap bgp <path>
> ```
> This standalone repository is archived for historical reference.

# remmap-bgp-audit

Zero-dependency offline BGP & RPKI/ROA security auditor for **FRR / Quagga**, **BIRD**, **Cisco IOS / IOS-XE / NX-OS**, **Arista EOS**, **Juniper Junos**, and **RPKI/ROA JSON snapshots**.

Ships with **24 deterministic rules (`BGP001`–`BGP024`)** grounded in **RFC 7454**, **RFC 8212**, **RFC 8326**, **RFC 9234**, and **RFC 9319**, with inline suppressions, baselines, **SARIF 2.1.0**, **AWS Security Hub ASFF**, a **GitHub Action**, an offline read-only **MCP server**, and an agent-ready **`SKILL.md`**.

## Why remmap-bgp-audit

- **100% offline, zero runtime dependencies:** Python 3.9+ standard library only — safe for air-gapped network ops and CI/CD pipelines.
- **Multi-vendor:** Audits FRR/Quagga, BIRD, Cisco IOS/IOS-XE/NX-OS, Arista EOS, Juniper Junos, and RPKI ROA JSON exports with one consistent rule catalog.
- **CI/CD & SIEM native:** Outputs `text`, `json`, `markdown`, `sarif` (GitHub Code Scanning, Elastic, Splunk), and `asff` (AWS Security Hub).
- **Agent-ready:** Built-in read-only stdio MCP server (`remmap-bgp-audit --mcp`) and audited `SKILL.md`.

## Installation

```bash
# PyPI
pip install remmap-bgp-audit

# Homebrew
brew install remmapai/tap/remmap-bgp-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-bgp-audit

# From source
git clone https://github.com/remmapai/remmap-bgp-audit.git
cd remmap-bgp-audit
pip install -e .
```

## Quick Start

```bash
# Audit router configs or ROA JSON snapshots
remmap-bgp-audit audit examples/frr/hardened.conf --fail-on warning

# Emit SARIF 2.1.0 for GitHub Code Scanning / Elastic / Splunk
remmap-bgp-audit audit routers/ --format sarif --output bgp-audit.sarif

# Emit AWS Security Hub ASFF
remmap-bgp-audit audit routers/ --format asff --aws-account-id 123456789012 --aws-region us-east-1 --output bgp-audit.asff.json

# Generate and apply a baseline
remmap-bgp-audit audit routers/ --write-baseline bgp-baseline.json --fail-on none
remmap-bgp-audit audit routers/ --baseline bgp-baseline.json --fail-on warning

# List all 24 rules
remmap-bgp-audit list-rules

# Start offline read-only stdio MCP server
remmap-bgp-audit --mcp
```

## GitHub Action

```yaml
- name: Audit BGP configs
  uses: remmapai/remmap-bgp-audit@v0.1.0
  with:
    path: network/routers
    fail-on: error
    sarif-file: bgp-audit.sarif
```

## Rule Catalog (`BGP001`–`BGP024`)

| Rule | Severity | Category | Summary |
| --- | --- | --- | --- |
| `BGP001` | ERROR | session | eBGP neighbor missing `maximum-prefix` limit |
| `BGP002` | ERROR | policy | eBGP neighbor missing inbound prefix/route filter |
| `BGP003` | ERROR | policy | eBGP neighbor missing outbound prefix/route filter |
| `BGP004` | WARNING | policy | eBGP neighbor missing RFC 9234 BGP role (`local-role`) |
| `BGP005` | ERROR | rpki | Missing RPKI / RTR origin validation |
| `BGP006` | WARNING | rpki | RPKI invalid routes not explicitly rejected |
| `BGP007` | WARNING | session | eBGP neighbor missing GTSM / TTL security (`ttl-security`) |
| `BGP008` | WARNING | auth | eBGP neighbor missing TCP-AO or MD5 authentication |
| `BGP009` | INFO | auth | Weak, default, or plaintext (`password 0`) BGP neighbor password |
| `BGP010` | ERROR | bogon | Private/reserved ASN on eBGP peer without `remove-private-as` |
| `BGP011` | ERROR | bogon | Bogon or RFC 1918 prefix advertised in BGP |
| `BGP012` | ERROR | policy | RFC 8212 `no bgp ebgp-requires-policy` configured |
| `BGP013` | ERROR | policy | Unguarded `default-originate` on eBGP neighbor without `route-map` |
| `BGP014` | WARNING | policy | `allowas-in` enabled on eBGP neighbor |
| `BGP015` | WARNING | policy | `as-override` or `disable-connected-check` enabled |
| `BGP016` | WARNING | policy | `soft-reconfiguration inbound` enabled instead of Route Refresh |
| `BGP017` | WARNING | rpki | Unauthenticated plaintext RPKI RTR transport (TCP 323) |
| `BGP018` | WARNING | rpki | Overly permissive RPKI ROA `maxLength` (RFC 9319) |
| `BGP019` | ERROR | rpki | Bogon prefix or private ASN in RPKI ROA snapshot |
| `BGP020` | WARNING | resilience | BGP neighbor change logging missing or disabled |
| `BGP021` | INFO | resilience | Missing BFD fast failover on eBGP peer |
| `BGP022` | INFO | resilience | Missing BGP graceful shutdown / RFC 8326 (`65535:0`) hygiene |
| `BGP023` | WARNING | policy | Overly broad `permit any` / `0.0.0.0/0 le 32` prefix-list or empty route-map |
| `BGP024` | WARNING | policy | Unfiltered `redistribute` into BGP without a `route-map` |

## Inline Suppressions

```text
! remmap-bgp-audit: ignore BGP021
neighbor 198.52.20.1 remote-as 64494
```

## License

MIT License — RemMap (`contact@remmap.com`). More free open-source security tools at [remmap.com/tools](https://remmap.com/tools).
