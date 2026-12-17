"""
Erreurs et événements de sécurité envoyés à l'agent par les applications du
cluster, nettoyés (scrub.py) puis mis en file pour Ripost.

- erreur : charge au format du paquet de monitoring Python (exception,
  request, response, environment, additional_context, user_id…) ;
- événement de sécurité : connexion, OTP, inscription, refus d'accès,
  leurre touché, sonde de scanner… (`event_type`, `outcome`, `ip`, compte
  déjà haché par l'application dans `account_key`).
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

from . import scrub

SECURITY_FIELDS = ("event_id", "timestamp", "microservice", "event_type", "outcome", "user_id",
                   "account_key", "ip", "user_agent", "country")
# Une signature de scanner (« dotenv », « wordpress ») est un nom, pas un secret
SIGNATURE_LABEL = re.compile(r"[a-z0-9_.-]{1,40}")


def error(payload: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(payload, dict) or not (payload.get("exception") or payload.get("error_id")):
        return None
    return {"type": "log", "payload": scrub.clean(payload)}


def security(payload: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(payload, dict) or not payload.get("event_type") or not payload.get("event_id"):
        return None
    event = {k: payload.get(k) for k in SECURITY_FIELDS if payload.get(k) not in (None, "")}
    event["event_type"] = str(event["event_type"])[:50].upper()
    if isinstance(payload.get("details"), dict):
        details = scrub.clean(payload["details"])
        label = payload["details"].get("signature")
        if isinstance(label, str) and SIGNATURE_LABEL.fullmatch(label):
            details["signature"] = label
        event["details"] = details
    return {"type": "security", **event}
