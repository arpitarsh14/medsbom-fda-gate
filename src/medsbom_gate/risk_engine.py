"""ISO 14971 & AAMI TIR57/SW96 patient-safety-adjusted vulnerability scoring engine."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path

from .parser import Component, SbomDocument


CLINICAL_SEVERITY_MULTIPLIER: dict[str, float] = {
    "NEGLIGIBLE": 0.4,
    "MINOR": 0.65,
    "SERIOUS": 0.85,
    "CRITICAL": 1.0,
    "CATASTROPHIC": 1.15,
}

EXPOSURE_MULTIPLIER: dict[str, float] = {
    "ISOLATED": 0.5,
    "INTERNAL_BUS": 0.75,
    "HOSPITAL_LAN": 0.9,
    "WAN_CLOUD": 1.05,
}

MITIGATION_FACTOR: dict[str, float] = {
    "NONE": 1.0,
    "PARTIAL": 0.7,
    "NOT_REACHABLE": 0.25,
    "COMPENSATING_CONTROL": 0.45,
}


@dataclass
class PrioritizedFinding:
    cve_id: str
    component: str
    version: str
    is_soup: bool
    cvss_base: float
    epss: float
    in_kev: bool
    patient_safety_score: float  # 0.0 - 10.0 scale
    residual_risk_score: float
    priority_tier: str  # P0_STOP_SHIP | P1_CRITICAL | P2_HIGH | P3_MONITOR | P4_ACCEPTED
    exploitability_status: str  # affected | not_affected | under_investigation
    justification: str
    clinical_severity: str
    exposure: str
    summary: str
    fixed_version: str


@dataclass
class GateEvaluation:
    device_name: str
    sbom_format: str
    sbom_completeness_pct: int
    total_components: int
    soup_count: int
    total_vulns: int
    stop_ship_count: int
    gate_passed: bool
    missing_elements: list[dict[str, str]]
    findings: list[PrioritizedFinding]

    def to_dict(self) -> dict:
        return {
            "device_name": self.device_name,
            "sbom_format": self.sbom_format,
            "sbom_completeness_pct": self.sbom_completeness_pct,
            "total_components": self.total_components,
            "soup_count": self.soup_count,
            "total_vulns": self.total_vulns,
            "stop_ship_count": self.stop_ship_count,
            "gate_passed": self.gate_passed,
            "missing_elements": self.missing_elements,
            "findings": [asdict(f) for f in self.findings],
        }


def _match_component(comp: Component, vuln: dict) -> bool:
    if vuln.get("purl_prefix") and comp.purl.startswith(vuln["purl_prefix"]):
        return True
    if comp.name.lower() == vuln.get("component", "").lower():
        affected = vuln.get("affected_versions", [])
        return not affected or comp.version in affected
    return False


def _priority_tier(score: float, in_kev: bool, status: str) -> str:
    if status == "not_affected":
        return "P4_ACCEPTED"
    if in_kev and score >= 7.0:
        return "P0_STOP_SHIP"
    if score >= 8.5:
        return "P0_STOP_SHIP"
    if score >= 7.0:
        return "P1_CRITICAL"
    if score >= 4.5:
        return "P2_HIGH"
    return "P3_MONITOR"


def evaluate_sbom(
    sbom: SbomDocument,
    vuln_feed_path: str | Path,
    device_profile_path: str | Path,
    min_sbom_completeness: int = 85,
) -> GateEvaluation:
    vulns = json.loads(Path(vuln_feed_path).read_text(encoding="utf-8")).get("vulnerabilities", [])
    profile = json.loads(Path(device_profile_path).read_text(encoding="utf-8"))

    default_clinical = profile.get("default_clinical_severity", "SERIOUS")
    default_exposure = profile.get("default_exposure", "HOSPITAL_LAN")
    component_overrides: dict[str, dict] = profile.get("components", {})

    findings: list[PrioritizedFinding] = []
    for comp in sbom.components:
        override = component_overrides.get(comp.name, {})
        clinical = override.get("clinical_severity", default_clinical)
        exposure = override.get("exposure", default_exposure)
        c_mult = CLINICAL_SEVERITY_MULTIPLIER.get(clinical, 0.85)
        e_mult = EXPOSURE_MULTIPLIER.get(exposure, 0.9)

        for v in vulns:
            if not _match_component(comp, v):
                continue
            cvss = float(v.get("cvss_base", 0.0))
            epss = float(v.get("epss", 0.0))
            in_kev = bool(v.get("in_kev", False))

            # Inherent patient-safety-adjusted risk before compensating controls
            exploit_boost = 1.15 if in_kev else (1.0 + (epss * 0.2))
            inherent = min(10.0, round(cvss * c_mult * e_mult * exploit_boost, 2))

            mitigation_info = override.get("mitigations", {}).get(v["id"], {})
            mitigation_state = mitigation_info.get("state", "NONE")
            justification = mitigation_info.get("justification", "No documented compensating control.")
            m_factor = MITIGATION_FACTOR.get(mitigation_state, 1.0)
            residual = min(10.0, round(inherent * m_factor, 2))

            if mitigation_state == "NOT_REACHABLE":
                vex_status = "not_affected"
            elif mitigation_state == "COMPENSATING_CONTROL":
                vex_status = "under_investigation"
            else:
                vex_status = "affected"

            tier = _priority_tier(residual, in_kev, vex_status)
            findings.append(
                PrioritizedFinding(
                    cve_id=v["id"],
                    component=comp.name,
                    version=comp.version,
                    is_soup=comp.is_soup,
                    cvss_base=cvss,
                    epss=epss,
                    in_kev=in_kev,
                    patient_safety_score=inherent,
                    residual_risk_score=residual,
                    priority_tier=tier,
                    exploitability_status=vex_status,
                    justification=justification,
                    clinical_severity=clinical,
                    exposure=exposure,
                    summary=v.get("summary", ""),
                    fixed_version=v.get("fixed_version", "unpatched"),
                )
            )

    findings.sort(key=lambda x: (x.priority_tier, -x.residual_risk_score, x.cve_id))
    stop_ships = sum(1 for f in findings if f.priority_tier == "P0_STOP_SHIP")
    gate_passed = stop_ships == 0 and sbom.completeness_pct >= min_sbom_completeness

    return GateEvaluation(
        device_name=profile.get("device_name", sbom.root_name),
        sbom_format=f"{sbom.spec_format} {sbom.spec_version}",
        sbom_completeness_pct=sbom.completeness_pct,
        total_components=len(sbom.components),
        soup_count=sum(1 for c in sbom.components if c.is_soup),
        total_vulns=len(findings),
        stop_ship_count=stop_ships,
        gate_passed=gate_passed,
        missing_elements=sbom.missing_elements,
        findings=findings,
    )
