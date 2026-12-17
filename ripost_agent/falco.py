"""
Alertes Falco reçues de falcosidekick (sortie « webhook » ou « cloudevents » :
le corps est l'alerte Falco en JSON dans les deux cas).

Filtrage avant tout envoi : seuls les champs d'une liste fermée sont gardés.
La ligne `output` de Falco et la ligne de commande du processus
(`proc.cmdline`, `proc.args`) ne sortent jamais : elles peuvent contenir des
secrets passés en argument ou des noms de fichiers de clients. Même chose
pour les chemins de fichiers (`fd.name`).
"""
from __future__ import annotations

from typing import Any, Dict, Optional

PRIORITIES = {"emergency": "critical", "alert": "critical", "critical": "critical",
              "error": "high", "warning": "warning", "notice": "info",
              "informational": "info", "debug": "info"}
# L'agent lit l'API Kubernetes : c'est son travail, pas un comportement suspect
OWN_RULES = ("Contact K8S API Server From Container",)
FIELDS = ("k8s.ns.name", "k8s.pod.name", "container.name", "container.image.repository",
          "container.image.tag", "proc.name", "proc.pname", "proc.exepath", "user.name",
          "evt.type", "fd.sip", "fd.sport", "fd.rip", "fd.rport", "fd.l4proto")


def normalize(payload: Dict[str, Any], own_pod: str = "") -> Optional[Dict[str, Any]]:
    """Alerte Falco → événement à envoyer (None si ce n'en est pas une, ou si
    c'est l'agent lui-même faisant son travail)"""
    if not isinstance(payload, dict) or not payload.get("rule"):
        return None
    fields = payload.get("output_fields") or {}
    if own_pod and fields.get("k8s.pod.name") == own_pod and payload["rule"] in OWN_RULES:
        return None
    kept = {k: fields[k] for k in FIELDS if fields.get(k) not in (None, "", "<NA>")}
    priority = str(payload.get("priority", "")).lower()
    return {"type": "falco", "time": payload.get("time"), "rule": str(payload["rule"])[:200],
            "priority": priority, "severity": PRIORITIES.get(priority, "info"),
            "tags": [str(t)[:50] for t in (payload.get("tags") or [])][:20],
            "fields": kept, "hostname": payload.get("hostname")}
