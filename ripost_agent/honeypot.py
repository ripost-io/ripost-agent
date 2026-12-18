"""
Leurres : visites reçues d'un piège de l'application (POST /honeypot, jeton
X-Honeypot-Token) et résolutions DNS de ses faux hôtes.

Une visite du piège est hostile par nature : elle devient un événement de
sécurité (HONEYPOT_HIT, ou une « morsure » : HONEYPOT_REGISTRATION,
HONEYPOT_CANARY, HONEYPOT_OPERATOR_VIEW), que les réflexes peuvent bannir.

Chaque visite sert un jeton propre (faux identifiants, faux hôtes
`<service>-<jeton>.<zone>`). L'agent garde 7 jours, sur son volume, le
lien jeton → adresse du visiteur : un événement HONEYPOT_DNS reçu sans
adresse (une tâche de l'application lit les requêtes DNS du faux domaine ;
le jeton dans details.jeton) reçoit celle du visiteur qui a eu ce jeton,
jamais celle du résolveur.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

KINDS = {"hit": "HONEYPOT_HIT", "registration": "HONEYPOT_REGISTRATION",
         "canary": "HONEYPOT_CANARY", "operator_view": "HONEYPOT_OPERATOR_VIEW"}
KEEP = timedelta(days=7)
MAX_TOKENS = 20000


def normalize(visit: Any, cluster: str) -> Optional[Dict[str, Any]]:
    """Visite du piège → événement de sécurité de l'agent"""
    if not isinstance(visit, dict) or not visit.get("token"):
        return None
    kind = str(visit.get("kind") or "hit")
    fields = visit.get("fields") if isinstance(visit.get("fields"), dict) else {}
    return {
        "type": "security",
        # une visite et l'enregistrement qui la suit partagent le jeton : le type entre dans l'identifiant
        "event_id": f"honeypot-{kind}-{visit['token']}"[:100],
        "timestamp": str(visit.get("at") or datetime.now(timezone.utc).isoformat()),
        "microservice": "honeypot",
        "event_type": KINDS.get(kind, "HONEYPOT_HIT"),
        "outcome": "failure",
        **({"ip": str(visit["ip"])[:45]} if visit.get("ip") else {}),
        **({"user_agent": str(visit["user_agent"])[:500]} if visit.get("user_agent") else {}),
        "details": {
            "path": str(visit.get("path") or "")[:300],
            "method": visit.get("method"),
            "host": visit.get("host"),
            "followed_link": visit.get("followed_token"),
            "reference": visit.get("reference"),
            # Valeurs saisies dans le piège (faux formulaires) : bornées, jamais des données réelles
            "fields": {str(k)[:50]: str(v)[:300] for k, v in list(fields.items())[:20]} or None,
            # « jeton » et non « token » : identifiant de visite, pas un secret (le filtre masque « token »)
            "jeton": str(visit["token"])[:64],
            "cluster": cluster,
            "source": "agent",
        },
    }


class Tokens:
    """Jeton servi par le piège → adresse du visiteur, gardé 7 jours sur disque"""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()

    def _read(self) -> Dict[str, Dict[str, str]]:
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, ValueError):
            return {}

    def remember(self, token: str, ip: Optional[str], now: Optional[datetime] = None) -> None:
        if not token or not ip:
            return
        now = now or datetime.now(timezone.utc)
        with self.lock:
            data = {t: v for t, v in self._read().items()
                    if datetime.fromisoformat(v["at"]) > now - KEEP}
            data.setdefault(token, {"ip": ip, "at": now.isoformat()})
            if len(data) > MAX_TOKENS:
                data = dict(sorted(data.items(), key=lambda kv: kv[1]["at"])[-MAX_TOKENS:])
            tmp = f"{self.path}.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)

    def visitor(self, token: str) -> Optional[str]:
        with self.lock:
            entry = self._read().get(token or "")
        return entry["ip"] if entry else None

    def enrich(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """HONEYPOT_DNS sans adresse : celle du visiteur qui a eu ce jeton"""
        details = event.get("details") or {}
        if event.get("event_type") == "HONEYPOT_DNS" and not event.get("ip") and details.get("jeton"):
            ip = self.visitor(str(details["jeton"]))
            if ip:
                event["ip"] = ip
                event["details"] = {**details, "adresse du visiteur": "retrouvée par le jeton"}
        return event
