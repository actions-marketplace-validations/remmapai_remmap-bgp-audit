"""Comprehensive positive and negative unit tests for remmap-bgp-audit."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from remmap_bgp_audit.cli import main
from remmap_bgp_audit.engine import audit_paths, audit_text, save_baseline
from remmap_bgp_audit.mcp_server import handle_request
from remmap_bgp_audit.report import format_asff, format_json, format_markdown, format_sarif, format_text
from remmap_bgp_audit.rules import RULES_LIST

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class TestBgpAuditRules(unittest.TestCase):
    def test_rule_catalog_has_24_unique_rules(self) -> None:
        self.assertEqual(len(RULES_LIST), 24)
        ids = [r.id for r in RULES_LIST]
        self.assertEqual(len(set(ids)), 24)
        self.assertEqual(ids[0], "BGP001")
        self.assertEqual(ids[-1], "BGP024")

    def test_hardened_examples_have_zero_findings(self) -> None:
        for rel in (
            "frr/hardened.conf",
            "bird/hardened.conf",
            "junos/hardened.junos",
            "rpki/hardened-roas.json",
        ):
            res = audit_paths([str(EXAMPLES / rel)])
            self.assertEqual(res["files_scanned"], 1, rel)
            self.assertEqual(res["findings"], [], f"Expected 0 findings for {rel}, got: {res['findings']}")

    def test_vulnerable_frr_triggers_expected_rules(self) -> None:
        res = audit_paths([str(EXAMPLES / "frr/vulnerable.conf")])
        ids = {f.rule_id for f in res["findings"]}
        expected = {
            "BGP001", "BGP002", "BGP003", "BGP004", "BGP006", "BGP007",
            "BGP009", "BGP010", "BGP011", "BGP012", "BGP013", "BGP014",
            "BGP015", "BGP016", "BGP017", "BGP020", "BGP021", "BGP022",
            "BGP023", "BGP024",
        }
        self.assertTrue(expected.issubset(ids), f"Missing rules: {expected - ids}")

    def test_missing_rpki_and_auth_on_minimal_ebgp(self) -> None:
        cfg = """
router bgp 64495
 neighbor 198.52.20.1 remote-as 64494
"""
        ids = {f.rule_id for f in audit_text(cfg, "ios.cfg")}
        self.assertTrue({"BGP001", "BGP002", "BGP003", "BGP004", "BGP005", "BGP007", "BGP008", "BGP020", "BGP021", "BGP022"}.issubset(ids))

    def test_ibgp_peer_does_not_trigger_ebgp_only_rules(self) -> None:
        cfg = """
router bgp 64495
 bgp log-neighbor-changes
 neighbor 198.52.10.2 remote-as 64495
"""
        self.assertEqual(audit_text(cfg, "ibgp.conf"), [])

    def test_vulnerable_bird_triggers_rules(self) -> None:
        cfg = """
protocol rpki r1 {
    transport tcp;
}
protocol bgp peer1 {
    local 198.52.10.1 as 64495;
    neighbor 198.52.20.1 as 65100;
    password "short";
    ipv4 {
        import all;
        export all;
    };
}
"""
        ids = {f.rule_id for f in audit_text(cfg, "bird.conf")}
        self.assertTrue({"BGP001", "BGP002", "BGP003", "BGP004", "BGP006", "BGP007", "BGP009", "BGP010", "BGP017", "BGP020", "BGP021", "BGP022"}.issubset(ids))

    def test_vulnerable_junos_triggers_rules(self) -> None:
        cfg = """
protocols {
    bgp {
        group EXT {
            type external;
            neighbor 198.52.20.1 {
                peer-as 64494;
            }
        }
    }
}
"""
        ids = {f.rule_id for f in audit_text(cfg, "router.junos")}
        self.assertTrue({"BGP001", "BGP002", "BGP003", "BGP004", "BGP005", "BGP007", "BGP008", "BGP020", "BGP021", "BGP022"}.issubset(ids))

    def test_vulnerable_rpki_json_triggers_rules(self) -> None:
        res = audit_paths([str(EXAMPLES / "rpki/vulnerable-roas.json")])
        ids = {f.rule_id for f in res["findings"]}
        self.assertEqual(ids, {"BGP017", "BGP018", "BGP019"})

    def test_inline_ignore_and_baseline(self) -> None:
        cfg = (EXAMPLES / "frr/hardened.conf").read_text(encoding="utf-8")
        cfg_no_bfd = cfg.replace(
            " neighbor 198.52.20.1 bfd\n",
            " ! remmap-bgp-audit: ignore BGP021\n",
        )
        cfg_ign = cfg.replace(" neighbor 198.52.20.1 bfd\n", "").replace(
            " neighbor 198.52.20.1 remote-as 64494\n",
            " ! remmap-bgp-audit: ignore BGP021\n neighbor 198.52.20.1 remote-as 64494\n",
        )
        self.assertEqual(audit_text(cfg_ign, "frr.conf"), [])
        self.assertEqual([f.rule_id for f in audit_text(cfg_no_bfd, "frr.conf")], ["BGP021"])

        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "v.conf"
            bpath = Path(td) / "baseline.json"
            cpath.write_text((EXAMPLES / "frr/vulnerable.conf").read_text(encoding="utf-8"), encoding="utf-8")
            res1 = audit_paths([str(cpath)])
            self.assertGreater(len(res1["findings"]), 0)
            save_baseline(str(bpath), res1["findings"])
            res2 = audit_paths([str(cpath)], baseline_path=str(bpath))
            self.assertEqual(res2["findings"], [])
            self.assertEqual(res2["suppressed_by_baseline"], len(res1["findings"]))

    def test_report_formats_sarif_asff_json_markdown_text(self) -> None:
        res = audit_paths([str(EXAMPLES / "frr/vulnerable.conf")])
        self.assertIn("BGP001", format_text(res))
        self.assertIn("BGP001", format_markdown(res))
        j = json.loads(format_json(res))
        self.assertEqual(j["tool"], "remmap-bgp-audit")
        sarif = json.loads(format_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreater(len(sarif["runs"][0]["results"]), 0)
        asff = json.loads(format_asff(res, aws_account_id="123456789012", aws_region="eu-west-1"))
        self.assertGreater(len(asff["Findings"]), 0)
        self.assertEqual(asff["Findings"][0]["SchemaVersion"], "2018-10-08")
        self.assertEqual(asff["Findings"][0]["AwsAccountId"], "123456789012")

    def test_mcp_server_protocol(self) -> None:
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "remmap-bgp-audit")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(tools["result"]["tools"]), 3)
        rules_call = handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_bgp_rules", "arguments": {}}})
        parsed_rules = json.loads(rules_call["result"]["content"][0]["text"])
        self.assertEqual(len(parsed_rules), 24)
        content_call = handle_request({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "audit_bgp_content", "arguments": {"content": "router bgp 64495\n no bgp ebgp-requires-policy\n", "filename": "frr.conf"}},
        })
        parsed = json.loads(content_call["result"]["content"][0]["text"])
        self.assertTrue(any(f["rule_id"] == "BGP012" for f in parsed["findings"]))

    def test_cli_exit_codes(self) -> None:
        self.assertEqual(main(["list-rules"]), 0)
        self.assertEqual(main(["audit", str(EXAMPLES / "frr/hardened.conf"), "--fail-on", "info"]), 0)
        self.assertEqual(main(["audit", str(EXAMPLES / "frr/vulnerable.conf"), "--fail-on", "error"]), 1)
        self.assertEqual(main(["audit", str(EXAMPLES / "frr/vulnerable.conf"), "--fail-on", "none"]), 0)


if __name__ == "__main__":
    unittest.main()
