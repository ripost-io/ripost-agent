"""
Nettoyage des erreurs et des événements avant tout envoi à Ripost.

Principe : ce qui peut contenir des données de vos utilisateurs ne sort pas,
même si l'application l'a envoyé à l'agent.
- corps des requêtes, valeurs saisies (`input`), variables locales des
  frames, paramètres des requêtes SQL, arguments des tâches : retirés ;
- chaîne de requête des URL : retirée ;
- toute clé qui ressemble à un secret (mot de passe, jeton, cookie, clé
  d'API…), à n'importe quelle profondeur : masquée ;
- message d'exception et trace : les chaînes entre guillemets sont masquées
  (« Fichier 'contrat-dupont.pdf' introuvable » → « Fichier '‹masqué›'
  introuvable »), puis tronqués.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

MASK = "‹masqué›"
SECRET_KEY = re.compile(r"pass(word|wd)?|secret|token|authori[sz]ation|cookie|session|api[_-]?key|"
                        r"private|credential|signature|otp|code_verif", re.I)
DROPPED_KEYS = {"body", "request_body", "input", "locals", "frame_locals", "params", "parameters",
                "args", "kwargs", "task_args", "task_kwargs", "data", "form", "files"}
QUOTED = re.compile(r"""(['"])(?:(?!\1).){2,}?\1""")
MAX_TEXT = 4000
MAX_DEPTH = 8


def mask_quotes(text: str, limit: int = MAX_TEXT) -> str:
    return QUOTED.sub(lambda m: f"{m.group(1)}{MASK}{m.group(1)}", text)[:limit]


def strip_query(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.split("?", 1)[0]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def clean(value: Any, depth: int = 0) -> Any:
    """Copie nettoyée d'une structure JSON"""
    if depth > MAX_DEPTH:
        return MASK
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            k = str(key)
            if k.lower() in DROPPED_KEYS:
                continue
            if SECRET_KEY.search(k):
                out[k] = MASK
            elif k.lower() in ("url", "request_url", "referer", "referrer") and isinstance(item, str):
                out[k] = strip_query(item)
            elif k.lower() in ("query_string", "query", "query_params", "request_query_params"):
                # Noms des paramètres seulement
                out[k] = sorted(item.keys()) if isinstance(item, dict) else MASK
            elif k.lower() in ("message", "exception_message", "exception_traceback", "traceback", "value") \
                    and isinstance(item, str):
                out[k] = mask_quotes(item)
            else:
                out[k] = clean(item, depth + 1)
        return out
    if isinstance(value, list):
        return [clean(v, depth + 1) for v in value[:200]]
    if isinstance(value, str):
        return value[:MAX_TEXT]
    return value
