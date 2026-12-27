from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from medsbom_gate.cli import main
from medsbom_gate.parser import parse_sbom
from medsbom_gate.reporter import format_vex_json
from medsbom_gate.risk_engine import evaluate_sbom

ROOT = Path(__file__).resolve().parent.parent
SBOM = ROOT / "examples" / "infusion-gateway-sbom.cdx.json"
VULNS = ROOT / "examples" / "sample-vuln-feed.json"
PROFILE = ROOT / "examples" / "device-profile.json"


class TestMedsbomGate(unittest.TestCase):
    def test_cyclonedx_parsing_and_soup_classification(self) -> None:
        doc = parse_sbom(SBOM)
        self.assertEqual(doc.spec_format, "CycloneDX")
        self.assertEqual(len(doc.components), 6)
        soup_count = sum(1 for c in doc.components if c.is_soup)
        self.assertEqual(soup_count, 5)  # pump-controller is first-party
        self.assertGreaterEqual(doc.completeness_pct, 90)
        self.assertTrue(doc.has_dependency_graph)

    def test_patient_safety_prioritization_and_vex(self) -> None:
        doc = parse_sbom(SBOM)
        ev = evaluate_sbom(doc, VULNS, PROFILE)
        self.assertFalse(ev.gate_passed)
        self.assertEqual(ev.stop_ship_count, 1)
        by_cve = {f.cve_id: f for f in ev.findings}
        self.assertEqual(by_cve["CVE-2023-38545"].priority_tier, "P0_STOP_SHIP")
        self.assertEqual(by_cve["CVE-2022-48174"].exploitability_status, "not_affected")
        self.assertEqual(by_cve["CVE-2022-48174"].priority_tier, "P4_ACCEPTED")
        self.assertEqual(by_cve["CVE-2023-28366"].exploitability_status, "under_investigation")

        vex = json.loads(format_vex_json(ev))
        self.assertEqual(vex["bomFormat"], "CycloneDX")
        self.assertEqual(len(vex["vulnerabilities"]), 5)

    def test_cli_stop_ship_exit_code(self) -> None:
        rc = main(
            [
                "evaluate",
                str(SBOM),
                "--vulns",
                str(VULNS),
                "--device-profile",
                str(PROFILE),
                "--fail-on-stop-ship",
            ]
        )
        self.assertEqual(rc, 2)

    def test_spdx_format_supported(self) -> None:
        spdx_sample = {
            "spdxVersion": "SPDX-2.3",
            "name": "sample-device",
            "creationInfo": {"creators": ["Tool: test"], "created": "2026-12-01T00:00:00Z"},
            "packages": [
                {
                    "SPDXID": "SPDXRef-openssl",
                    "name": "openssl",
                    "versionInfo": "3.0.12",
                    "supplier": "Organization: OpenSSL",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@3.0.12"}],
                    "checksums": [{"algorithm": "SHA256", "checksumValue": "abcd"}],
                }
            ],
            "relationships": [{"relationshipType": "DEPENDS_ON"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sbom.spdx.json"
            p.write_text(json.dumps(spdx_sample), encoding="utf-8")
            doc = parse_sbom(p)
            self.assertEqual(doc.spec_format, "SPDX")
            self.assertEqual(doc.completeness_pct, 100)


if __name__ == "__main__":
    unittest.main()
