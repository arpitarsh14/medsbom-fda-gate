"""CycloneDX & SPDX SBOM parser + NTIA / FDA 524B minimum-elements validator."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path


@dataclass
class Component:
    name: str
    version: str
    supplier: str = ""
    purl: str = ""
    bom_ref: str = ""
    comp_type: str = "library"
    licenses: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    is_soup: bool = True
    cpe: str = ""


@dataclass
class SbomDocument:
    spec_format: str  # CycloneDX | SPDX
    spec_version: str
    author: str
    timestamp: str
    root_name: str
    components: list[Component]
    has_dependency_graph: bool
    missing_elements: list[dict[str, str]]
    completeness_pct: int


def parse_sbom(path: str | Path) -> SbomDocument:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(data)
    if "spdxVersion" in data or "packages" in data:
        return _parse_spdx(data)
    raise ValueError(f"Unsupported SBOM format in {path}; expected CycloneDX or SPDX JSON.")


def _parse_cyclonedx(data: dict) -> SbomDocument:
    meta = data.get("metadata", {})
    root_comp = meta.get("component", {})
    author = ""
    if meta.get("authors"):
        author = meta["authors"][0].get("name", "")
    elif meta.get("supplier", {}).get("name"):
        author = meta["supplier"]["name"]
    elif meta.get("tools"):
        tools = meta["tools"]
        if isinstance(tools, list) and tools:
            author = tools[0].get("name", "")
        elif isinstance(tools, dict) and tools.get("components"):
            author = tools["components"][0].get("name", "")

    timestamp = meta.get("timestamp", "")
    components: list[Component] = []
    for raw in data.get("components", []):
        supplier = ""
        if isinstance(raw.get("supplier"), dict):
            supplier = raw["supplier"].get("name", "")
        elif isinstance(raw.get("publisher"), str):
            supplier = raw["publisher"]
        licenses = []
        for lic in raw.get("licenses", []):
            if "license" in lic:
                licenses.append(lic["license"].get("id") or lic["license"].get("name", ""))
            elif "expression" in lic:
                licenses.append(lic["expression"])
        hashes = [f"{h.get('alg', '')}:{h.get('content', '')}" for h in raw.get("hashes", [])]
        scope_soup = True
        for prop in raw.get("properties", []):
            if prop.get("name") == "medsec:origin" and prop.get("value") == "first-party":
                scope_soup = False
        components.append(
            Component(
                name=raw.get("name", ""),
                version=raw.get("version", ""),
                supplier=supplier,
                purl=raw.get("purl", ""),
                bom_ref=raw.get("bom-ref", raw.get("name", "")),
                comp_type=raw.get("type", "library"),
                licenses=[l for l in licenses if l],
                hashes=hashes,
                is_soup=scope_soup,
                cpe=raw.get("cpe", ""),
            )
        )

    deps = data.get("dependencies", [])
    has_dep_graph = bool(deps)
    return _validate_fda_elements(
        spec_format="CycloneDX",
        spec_version=str(data.get("specVersion", "unknown")),
        author=author,
        timestamp=timestamp,
        root_name=root_comp.get("name", "unknown-device"),
        components=components,
        has_dependency_graph=has_dep_graph,
    )


def _parse_spdx(data: dict) -> SbomDocument:
    creation = data.get("creationInfo", {})
    creators = creation.get("creators", [])
    author = creators[0] if creators else ""
    timestamp = creation.get("created", "")
    components: list[Component] = []
    for pkg in data.get("packages", []):
        purl = ""
        for ref in pkg.get("externalRefs", []):
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
        hashes = [f"{c.get('algorithm', '')}:{c.get('checksumValue', '')}" for c in pkg.get("checksums", [])]
        lic = pkg.get("licenseConcluded") or pkg.get("licenseDeclared") or ""
        components.append(
            Component(
                name=pkg.get("name", ""),
                version=pkg.get("versionInfo", ""),
                supplier=pkg.get("supplier", "").replace("Organization: ", "").strip(),
                purl=purl,
                bom_ref=pkg.get("SPDXID", pkg.get("name", "")),
                licenses=[lic] if lic and lic != "NOASSERTION" else [],
                hashes=hashes,
                is_soup=True,
            )
        )
    has_dep_graph = any(r.get("relationshipType") in {"DEPENDS_ON", "CONTAINS"} for r in data.get("relationships", []))
    return _validate_fda_elements(
        spec_format="SPDX",
        spec_version=str(data.get("spdxVersion", "unknown")),
        author=author,
        timestamp=timestamp,
        root_name=data.get("name", "unknown-device"),
        components=components,
        has_dependency_graph=has_dep_graph,
    )


def _validate_fda_elements(
    *,
    spec_format: str,
    spec_version: str,
    author: str,
    timestamp: str,
    root_name: str,
    components: list[Component],
    has_dependency_graph: bool,
) -> SbomDocument:
    """Validate NTIA 7 minimum elements + FDA Section 524B/2023 guidance checks."""
    missing: list[dict[str, str]] = []
    total_checks = 3  # author, timestamp, dependency graph
    passed_checks = 0

    if author:
        passed_checks += 1
    else:
        missing.append({"scope": "document", "field": "author", "reason": "NTIA/FDA requires SBOM Author Name"})

    if timestamp:
        passed_checks += 1
    else:
        missing.append({"scope": "document", "field": "timestamp", "reason": "NTIA/FDA requires ISO-8601 Timestamp"})

    if has_dependency_graph:
        passed_checks += 1
    else:
        missing.append(
            {"scope": "document", "field": "dependencies", "reason": "NTIA/FDA requires Dependency Relationships"}
        )

    for comp in components:
        for field_name, val, reason in (
            ("supplier", comp.supplier, "Missing Supplier Name"),
            ("name", comp.name, "Missing Component Name"),
            ("version", comp.version, "Missing Component Version"),
            ("unique_id", comp.purl or comp.cpe, "Missing Unique Identifier (purl/CPE)"),
            ("hash", comp.hashes, "FDA recommends cryptographic hash (SHA-256)"),
        ):
            total_checks += 1
            if val:
                passed_checks += 1
            else:
                missing.append({"scope": f"{comp.name}@{comp.version}", "field": field_name, "reason": reason})

    completeness = round((passed_checks / total_checks) * 100) if total_checks else 0
    return SbomDocument(
        spec_format=spec_format,
        spec_version=spec_version,
        author=author,
        timestamp=timestamp,
        root_name=root_name,
        components=components,
        has_dependency_graph=has_dependency_graph,
        missing_elements=missing,
        completeness_pct=completeness,
    )
