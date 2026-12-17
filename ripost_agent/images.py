"""
Failles des images en service, lues dans les rapports de Trivy Operator.

Trivy Operator publie un `VulnerabilityReport` par conteneur (et un
`ExposedSecretReport` : secret en clair dans l'image). L'agent ne fait que les
lire et les résumer ; Ripost les trie (EPSS, KEV, exploitabilité) comme les
autres failles.

Seules les failles corrigeables (version corrigée connue), de gravité moyenne
ou plus, sont envoyées : c'est ce sur quoi on peut agir. Les rapports des
anciennes révisions (ReplicaSet à zéro réplique, gardés pour un retour
arrière) sont ignorés : sans ce filtre, une faille corrigée par un
déploiement resterait ouverte.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Iterator, List, Optional

SEVERITIES = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "low"}
KEPT = ("critical", "high", "medium")
# Les rapports se lisent par pages : 65 rapports pèsent déjà ~70 Mo de JSON
PAGE_SIZE = 10


def _image(report: Dict[str, Any]) -> str:
    """Image sans étiquette, registre compris : c'est l'actif dans Ripost."""
    body = report.get("report", {})
    artifact = body.get("artifact") or {}
    registry = (body.get("registry") or {}).get("server") or ""
    repository = artifact.get("repository") or "image-inconnue"
    return f"{registry}/{repository}" if registry else repository


def _where(report: Dict[str, Any]) -> Dict[str, Optional[str]]:
    meta = report.get("metadata", {})
    labels = meta.get("labels") or {}
    return {"namespace": meta.get("namespace"),
            "workload": f"{labels.get('trivy-operator.resource.kind', '?')}/"
                        f"{labels.get('trivy-operator.resource.name', '?')}",
            "container": labels.get("trivy-operator.container.name")}


def vulnerabilities(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Un VulnerabilityReport → failles à envoyer"""
    image, where = _image(report), _where(report)
    tag = ((report.get("report", {}).get("artifact") or {}).get("tag")) or None
    out = []
    for v in report.get("report", {}).get("vulnerabilities", []) or []:
        severity = SEVERITIES.get(str(v.get("severity", "")).upper(), "low")
        if not v.get("fixedVersion") or severity not in KEPT:
            continue
        out.append({"image": image, "tag": tag, **where,
                    "package": v.get("resource"), "installed": v.get("installedVersion"),
                    "fixed": v.get("fixedVersion"), "cve": v.get("vulnerabilityID"),
                    "severity": severity, "title": (v.get("title") or "")[:300],
                    "url": v.get("primaryLink")})
    return out


def secrets(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Un ExposedSecretReport → secrets en clair (jamais leur valeur)"""
    image, where = _image(report), _where(report)
    return [{"image": image, **where, "rule": s.get("ruleID"), "category": s.get("category"),
             "title": s.get("title"), "path": s.get("target"),
             "severity": SEVERITIES.get(str(s.get("severity", "")).upper(), "critical")}
            for s in report.get("report", {}).get("secrets", []) or []]


def pages(list_page) -> Iterator[Dict[str, Any]]:
    """Éléments d'une liste Kubernetes, page par page : seule la page en
    cours reste en mémoire."""
    cont = None
    while True:
        kwargs = {"limit": PAGE_SIZE}
        if cont:
            kwargs["_continue"] = cont
        page = list_page(**kwargs)
        yield from page.get("items", [])
        cont = (page.get("metadata") or {}).get("continue")
        if not cont:
            return


def current(report: Dict[str, Any], active_replicasets: Optional[set]) -> bool:
    """Le rapport concerne-t-il une révision en service ?"""
    if active_replicasets is None:
        return True
    labels = report.get("metadata", {}).get("labels") or {}
    if labels.get("trivy-operator.resource.kind") != "ReplicaSet":
        return True
    key = (report.get("metadata", {}).get("namespace"), labels.get("trivy-operator.resource.name"))
    return key in active_replicasets


def collect(vuln_reports: Iterable[Dict[str, Any]], secret_reports: Iterable[Dict[str, Any]],
            active_replicasets: Optional[set]) -> Dict[str, List[Dict[str, Any]]]:
    vulns: List[Dict[str, Any]] = []
    found_secrets: List[Dict[str, Any]] = []
    for r in vuln_reports:
        if current(r, active_replicasets):
            vulns += vulnerabilities(r)
    for r in secret_reports:
        if current(r, active_replicasets):
            found_secrets += secrets(r)
    return {"vulnerabilities": vulns, "secrets": found_secrets}
