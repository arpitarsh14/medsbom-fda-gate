# FDA Section 524B SBOM & Patient-Safety Vulnerability Report

- **Device:** `Smart Infusion Gateway v2.4 (Class II)`
- **SBOM Format:** CycloneDX 1.5
- **NTIA/FDA Completeness Score:** **97%**
- **Components / IEC 62304 SOUP:** 6 total / 5 SOUP
- **Prioritized Vulnerabilities:** 5 (1 P0 Stop-Ship)
- **Release Gate Verdict:** **FAIL (STOP-SHIP / SBOM GAP)**

## Priority Distribution (Residual Patient-Safety Risk)

```mermaid
pie showData
    title Findings by Patient-Safety Priority Tier
    "P0_STOP_SHIP" : 1
    "P2_HIGH" : 1
    "P3_MONITOR" : 1
    "P4_ACCEPTED" : 2
```

## Prioritized Vulnerability Register (ISO 14971 / AAMI TIR57)

| Tier | CVE | Component | SOUP | CVSS | KEV | EPSS | Inherent | Residual | VEX Status | Fixed In |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `P0_STOP_SHIP` | `CVE-2023-38545` | `libcurl@8.4.0` | Yes | 9.8 | YES | 0.94 | 10.00 | **10.00** | `affected` | `8.4.1+` |
| `P2_HIGH` | `CVE-2024-0727` | `openssl@3.0.12` | Yes | 5.5 | no | 0.08 | 5.03 | **5.03** | `affected` | `3.0.13` |
| `P3_MONITOR` | `CVE-2023-28366` | `mosquitto@2.0.17` | Yes | 7.5 | no | 0.42 | 7.32 | **3.29** | `under_investigation` | `2.0.18` |
| `P4_ACCEPTED` | `CVE-2022-48174` | `busybox@1.36.1` | Yes | 9.8 | no | 0.35 | 6.68 | **1.67** | `not_affected` | `1.36.2` |
| `P4_ACCEPTED` | `CVE-2023-7104` | `sqlite@3.43.1` | Yes | 7.3 | no | 0.03 | 4.68 | **1.17** | `not_affected` | `3.44.2` |

## SBOM Completeness Gaps (1)

| Scope | Missing Field | FDA / NTIA Note |
| :--- | :--- | :--- |
| `sqlite@3.43.1` | `hash` | FDA recommends cryptographic hash (SHA-256) |
