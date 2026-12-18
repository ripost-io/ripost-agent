"""Réglages de l'agent, lus dans l'environnement (posés par le chart Helm)."""
import json
import logging
import os
from dataclasses import dataclass, field

# Espaces de noms du système, jamais surveillés sauf demande explicite
SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease")


def _list(name: str) -> list:
    return [v.strip() for v in os.getenv(name, "").split(",") if v.strip()]


def _json_list(name: str) -> list:
    try:
        value = json.loads(os.getenv(name) or "[]")
    except ValueError:
        logging.getLogger("ripost-agent").warning("%s illisible (JSON attendu) : ignoré", name)
        return []
    return value if isinstance(value, list) else []


def _json_dict(name: str) -> dict:
    try:
        value = json.loads(os.getenv(name) or "{}")
    except ValueError:
        logging.getLogger("ripost-agent").warning("%s illisible (JSON attendu) : ignoré", name)
        return {}
    return value if isinstance(value, dict) else {}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


@dataclass
class Config:
    url: str = ""
    token: str = ""
    cluster: str = ""
    # Vide : tous les espaces de noms, sauf ceux du système et ceux exclus
    namespaces: list = field(default_factory=list)
    exclude_namespaces: list = field(default_factory=list)
    # Registres d'images attendus (préfixes) ; vide : contrôle désactivé
    registries: list = field(default_factory=list)
    # Annotations qui assument l'absence de sonde de vie, en plus de ripost.io/no-probe
    no_probe_annotations: list = field(default_factory=list)
    state_every: int = 300
    images_every: int = 3600
    heartbeat_every: int = 60
    listen_port: int = 8080
    # Jeton que Falco (falcosidekick) doit présenter ; vide : pas de contrôle
    falco_token: str = ""
    # Jeton que les applications présentent (erreurs, événements) ; vide : pas de contrôle
    ingest_token: str = ""
    spool_dir: str = "/var/lib/ripost-agent"
    # Pods de l'ingress lus chaque minute : [{namespace, selector, container?}]
    ingress_sources: list = field(default_factory=list)
    # Motifs cherchés dans les journaux d'applications :
    # [{name, namespace, selector, match, event_type, hint?, container?}]
    log_patterns: list = field(default_factory=list)
    ingress_every: int = 60
    # Webhooks (format Slack : {"text": …}) prévenus par l'agent lui-même
    # quand Ripost ne reçoit plus rien depuis `fallback_after` secondes
    fallback_webhooks: list = field(default_factory=list)
    fallback_after: int = 900
    # Réflexes (reflexes.py), observation seulement dans cette version
    reflexes: list = field(default_factory=list)
    # Actions activées par le chart (actions.py) ; vide : aucune
    actions: dict = field(default_factory=dict)
    # Préprod des correctifs (previews.py) ; vide : aucune
    previews: dict = field(default_factory=dict)
    # Jeton du piège de l'application (POST /honeypot) ; vide : entrée fermée
    honeypot_token: str = ""
    # Applications prévenues d'une erreur reçue : [{name, url, min_status, require_user}]
    error_hooks: list = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            url=os.getenv("RIPOST_URL", "https://api.ripost.io").rstrip("/"),
            token=os.getenv("RIPOST_TOKEN", ""),
            cluster=os.getenv("RIPOST_CLUSTER", ""),
            namespaces=_list("RIPOST_NAMESPACES"),
            exclude_namespaces=_list("RIPOST_EXCLUDE_NAMESPACES"),
            registries=_list("RIPOST_REGISTRIES"),
            no_probe_annotations=_list("RIPOST_NO_PROBE_ANNOTATIONS"),
            state_every=_int("RIPOST_STATE_EVERY", 300),
            images_every=_int("RIPOST_IMAGES_EVERY", 3600),
            heartbeat_every=_int("RIPOST_HEARTBEAT_EVERY", 60),
            listen_port=_int("RIPOST_LISTEN_PORT", 8080),
            falco_token=os.getenv("RIPOST_FALCO_TOKEN", ""),
            ingest_token=os.getenv("RIPOST_INGEST_TOKEN", ""),
            spool_dir=os.getenv("RIPOST_SPOOL_DIR", "/var/lib/ripost-agent"),
            ingress_sources=[s for s in _json_list("RIPOST_INGRESS_SOURCES") if isinstance(s, dict)
                             and s.get("namespace")],
            log_patterns=_json_list("RIPOST_LOG_PATTERNS"),
            ingress_every=_int("RIPOST_INGRESS_EVERY", 60),
            fallback_webhooks=_list("RIPOST_FALLBACK_WEBHOOKS"),
            fallback_after=_int("RIPOST_FALLBACK_AFTER", 900),
            reflexes=_json_list("RIPOST_REFLEXES"),
            actions=_json_dict("RIPOST_ACTIONS"),
            previews=_json_dict("RIPOST_PREVIEWS"),
            honeypot_token=os.getenv("RIPOST_HONEYPOT_TOKEN", ""),
            error_hooks=[h for h in _json_list("RIPOST_ERROR_HOOKS") if isinstance(h, dict) and h.get("url")],
        )

    def watched(self, namespace: str) -> bool:
        if self.namespaces:
            return namespace in self.namespaces
        return namespace not in SYSTEM_NAMESPACES and namespace not in self.exclude_namespaces
