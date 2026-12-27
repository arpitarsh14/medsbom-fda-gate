"""Report and CycloneDX VEX generators for medsbom-fda-gate."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid

from .risk_engine import GateEvaluation


def format_markdown(ev: GateEvaluation) -> str:
    gate_label = "PASS" if ev.gate_passed else "FAIL (STOP-SHIP / SBOM GAP)"
    tier_counts = {"P0_STOP_SHIP": 0, "P1_CRITICAL": 0, "P2_HIGH": 0, "P3_MONITOR": 0, "P4_ACCEPTED": 0}
    for f in ev.findings:
        tier_counts[f.priority_tier] = tier_counts.get(f.priority_tier, 0) + 1

    lines = [
        f"# FDA Section 524B SBOM & Patient-Safety Vulnerability Report",
        "",
        f"- **Device:** `{ev.device_name}`",
        f"- **SBOM Format:** {ev.sbom_format}",
        f"- **NTIA/FDA Completeness Score:** **{ev.sbom_completeness_pct}%**",
        f"- **Components / IEC 62304 SOUP:** {ev.total_components} total / {ev.soup_count} SOUP",
        f"- **Prioritized Vulnerabilities:** {ev.total_vulns} ({ev.stop_ship_count} P0 Stop-Ship)",
        f"- **Release Gate Verdict:** **{gate_label}**",
        "",
        "## Priority Distribution (Residual Patient-Safety Risk)",
        "",
        "```mermaid",
        "pie showData",
        '    title Findings by Patient-Safety Priority Tier',
    ]
    for tier, count in tier_counts.items():
        if count > 0:
            lines.append(f'    "{tier}" : {count}')
    lines.extend(
        [
            "```",
            "",
            "## Prioritized Vulnerability Register (ISO 14971 / AAMI TIR57)",
            "",
            "| Tier | CVE | Component | SOUP | CVSS | KEV | EPSS | Inherent | Residual | VEX Status | Fixed In |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |",
        ]
    )
    for f in ev.findings:
        lines.append(
            f"| `{f.priority_tier}` | `{f.cve_id}` | `{f.component}@{f.version}` | "
            f"{'Yes' if f.is_soup else 'No'} | {f.cvss_base:.1f} | {'YES' if f.in_kev else 'no'} | "
            f"{f.epss:.2f} | {f.patient_safety_score:.2f} | **{f.residual_risk_score:.2f}** | "
            f"`{f.exploitability_status}` | `{f.fixed_version}` |"
        )

    if ev.missing_elements:
        lines.extend(
            [
                "",
                f"## SBOM Completeness Gaps ({len(ev.missing_elements)})",
                "",
                "| Scope | Missing Field | FDA / NTIA Note |",
                "| :--- | :--- | :--- |",
            ]
        )
        for m in ev.missing_elements:
            lines.append(f"| `{m['scope']}` | `{m['field']}` | {m['reason']} |")

    return "\n".join(lines).rstrip() + "\n"


def format_vex_json(ev: GateEvaluation) -> str:
    """Emit a CycloneDX 1.5 VEX document capturing exploitability determinations."""
    vex_vulns = []
    for f in ev.findings:
        vex_vulns.append(
            {
                "id": f.cve_id,
                "source": {"name": "NVD / CISA KEV"},
                "ratings": [
                    {
                        "score": f.cvss_base,
                        "method": "CVSSv31",
                        "severity": "critical" if f.cvss_base >= 9.0 else "high" if f.cvss_base >= 7.0 else "medium",
                    }
                ],
                "description": f.summary,
                "analysis": {
                    "state": f.exploitability_status,
                    "detail": (
                        f"Priority={f.priority_tier}; ClinicalSeverity={f.clinical_severity}; "
                        f"Exposure={f.exposure}; ResidualRisk={f.residual_risk_score}; "
                        f"Justification={f.justification}"
                    ),
                },
                "affects": [{"ref": f"{f.component}@{f.version}"}],
            }
        )

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "device", "name": ev.device_name},
        },
        "vulnerabilities": vex_vulns,
    }
    return json.dumps(doc, indent=2)


def format_text(ev: GateEvaluation) -> str:
    lines = [
        f"medsbom-fda-gate Evaluation — {ev.device_name}",
        f"SBOM Format   : {ev.sbom_format} | Completeness: {ev.sbom_completeness_pct}%",
        f"Components    : {ev.total_components} ({ev.soup_count} IEC 62304 SOUP)",
        f"Vulns         : {ev.total_vulns} total | {ev.stop_ship_count} P0_STOP_SHIP",
        f"Gate Verdict  : {'PASS' if ev.gate_passed else 'FAIL'}",
        "-" * 82,
    ]
    for f in ev.findings:
        lines.append(
            f"[{f.priority_tier:<12}] {f.cve_id:<15} {f.component}@{f.version:<10} "
            f"CVSS={f.cvss_base:.1f} KEV={'Y' if f.in_kev else 'N'} Res={f.residual_risk_score:.2f} ({f.exploitability_status})"
        )
    return "\n".join(lines)
