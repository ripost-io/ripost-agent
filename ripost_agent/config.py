"""Réglages de l'agent, lus dans l'environnement (posés par le chart Helm)."""
import os
from dataclasses import dataclass, field

# Espaces de noms du système, jamais surveillés sauf demande explicite
SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease")


def _list(name: str) -> list:
    return [v.strip() for v in os.getenv(name, "").split(",") if v.strip()]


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
        )

    def watched(self, namespace: str) -> bool:
        if self.namespaces:
            return namespace in self.namespaces
        return namespace not in SYSTEM_NAMESPACES and namespace not in self.exclude_namespaces
