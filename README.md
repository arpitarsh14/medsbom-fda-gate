# medsbom-fda-gate

> **FDA Section 524B SBOM validator, IEC 62304 SOUP classifier, and ISO 14971 patient-safety vulnerability prioritization gate.**  
> Zero third-party dependencies. Supports **CycloneDX 1.5** and **SPDX 2.3** JSON inputs, plus **CycloneDX VEX** output.

---

## Why I Built This

Traditional CVSS-only scanners fail medical device teams because they treat every high-CVSS CVE equally—regardless of **clinical harm**, **network exposure**, **active exploitation (CISA KEV / EPSS)**, or whether the vulnerable code path is **compiled out**.

`medsbom-fda-gate` bridges software supply chain security with regulated MedTech risk management:

1. **NTIA / FDA 524B Completeness Audit** — checks author, timestamp, dependency graph, supplier, name, version, unique ID (`purl`/`CPE`), and SHA-256 hashes.
2. **IEC 62304 SOUP Classification** — distinguishes first-party code from third-party Software of Unknown Provenance (SOUP).
3. **Patient-Safety-Adjusted Risk Scoring** — combines `CVSS × Clinical Severity (ISO 14971) × Exposure × KEV/EPSS × Reachability/Mitigation` into auditable Inherent vs. Residual risk scores.
4. **Automated VEX Emission & CI Gate** — outputs **CycloneDX 1.5 VEX JSON** with `affected` / `under_investigation` / `not_affected` determinations and fails CI when `P0_STOP_SHIP` findings exist or SBOM completeness falls below threshold.

---

## Architecture

```mermaid
flowchart LR
    A["SBOM\n(CycloneDX / SPDX JSON)"] --> D["medsbom-fda-gate"]
    B["Vulnerability Feed\n(CVSS, CISA KEV, EPSS)"] --> D
    C["ISO 14971 Device Profile\n(Clinical Severity, Exposure,\nReachability & Mitigations)"] --> D
    D --> E["FDA 524B Markdown\nReport & SOUP List"]
    D --> F["CycloneDX 1.5\nVEX JSON"]
    D --> G["CI/CD Release Gate\n(--fail-on-stop-ship)"]
```

---

## Verified Demo Output (`Smart Infusion Gateway v2.4`)

Using the included illustrative offline feed (`examples/sample-vuln-feed.json`) and Class II device profile:

- **SBOM Completeness:** `97%` (flags missing SHA-256 hash on `sqlite@3.43.1`)
- **Components / SOUP:** `6` total / `5` IEC 62304 SOUP
- **Release Gate Verdict:** **`FAIL`** (`1 P0_STOP_SHIP`)

| Tier | CVE | Component | CVSS | KEV | EPSS | Residual Score | VEX Status | Why |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- | :--- |
| `P0_STOP_SHIP` | `CVE-2023-38545` | `libcurl@8.4.0` | 9.8 | **YES** | 0.94 | **10.00** | `affected` | WAN/Cloud reachable during telemetry sync |
| `P2_HIGH` | `CVE-2024-0727` | `openssl@3.0.12` | 5.5 | no | 0.08 | **5.03** | `affected` | Critical clinical severity on hospital LAN |
| `P3_MONITOR` | `CVE-2023-28366` | `mosquitto@2.0.17` | 7.5 | no | 0.42 | **3.29** | `under_investigation` | Mitigated by mTLS clinic VLAN + QoS 1 cap |
| `P4_ACCEPTED` | `CVE-2022-48174` | `busybox@1.36.1` | 9.8 | no | 0.35 | **1.67** | `not_affected` | Vulnerable `ash awk` applet compiled out |
| `P4_ACCEPTED` | `CVE-2023-7104` | `sqlite@3.43.1` | 7.3 | no | 0.03 | **1.17** | `not_affected` | FTS3 extension disabled in production build |

Pre-generated sample outputs live in [`examples/output/`](examples/output/):
- [`fda-524b-report.md`](examples/output/fda-524b-report.md)
- [`infusion-gateway.vex.json`](examples/output/infusion-gateway.vex.json)

---

## Quick Start

```bash
# Run unit tests (Python 3.10+, zero external dependencies)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Evaluate SBOM and emit FDA 524B Markdown report
PYTHONPATH=src python3 -m medsbom_gate evaluate \
  examples/infusion-gateway-sbom.cdx.json \
  --vulns examples/sample-vuln-feed.json \
  --device-profile examples/device-profile.json \
  --format markdown \
  --output examples/output/fda-524b-report.md

# Emit CycloneDX 1.5 VEX JSON
PYTHONPATH=src python3 -m medsbom_gate evaluate \
  examples/infusion-gateway-sbom.cdx.json \
  --vulns examples/sample-vuln-feed.json \
  --device-profile examples/device-profile.json \
  --format vex \
  --output examples/output/infusion-gateway.vex.json

# Enforce CI/CD release gate (returns exit code 2 on stop-ship / SBOM gap)
PYTHONPATH=src python3 -m medsbom_gate evaluate \
  examples/infusion-gateway-sbom.cdx.json \
  --vulns examples/sample-vuln-feed.json \
  --device-profile examples/device-profile.json \
  --fail-on-stop-ship
```

---

## Disclaimer
The sample vulnerability records in `examples/sample-vuln-feed.json` are illustrative offline fixtures for demonstration and unit testing.

## Roadmap
- Optional live enrichment via OSV.dev / NVD / CISA KEV feeds
- CSV export for Quality Management System (QMS) / SOUP registers
- GitHub Action composite wrapper for drop-in PR gating

## Author
**Arpit Sharma** — Medical Device Cybersecurity & Embedded Product Security Engineer  
[LinkedIn](https://www.linkedin.com/in/arpit-sharma-91455384) · [GitHub](https://github.com/arpitarsh14)

## License
MIT License — see [LICENSE](LICENSE).
