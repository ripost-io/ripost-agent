"""
Liaison avec Ripost : HTTPS sortant uniquement, jeton de l'agent.

Les relevés (état, images) sont complets à chaque passage : un envoi manqué
est remplacé par le suivant. Les événements (Falco) sont gardés sur disque
tant que Ripost ne les a pas reçus, 2 000 au plus (les plus anciens partent
d'abord).
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from . import __version__

SPOOL_MAX = 2000
BATCH = 200


class RipostError(Exception):
    pass


class Client:
    def __init__(self, url: str, token: str, spool_dir: str):
        self.base = f"{url}/api/v1/agent/v1"
        self.token = token
        self.spool = os.path.join(spool_dir, "events.jsonl")
        self.lock = threading.Lock()
        # Dernier envoi réussi et dernière erreur : l'agent prévient seul si Ripost se tait
        self.last_ok: Optional[float] = None
        self.last_error: Optional[str] = None
        os.makedirs(spool_dir, exist_ok=True)

    def get(self, path: str) -> Dict[str, Any]:
        return self.post(path, None)

    def post(self, path: str, body: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        request = urllib.request.Request(
            f"{self.base}/{path}", data=None if body is None else json.dumps(body, default=str).encode(),
            method="GET" if body is None else "POST",
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                     "User-Agent": f"ripost-agent/{__version__}"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                raw = response.read()
        except urllib.error.HTTPError as e:
            self.last_error = f"HTTP {e.code} sur {path}"
            raise RipostError(f"HTTP {e.code} sur {path} : {e.read()[:300]!r}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            self.last_error = f"injoignable ({type(e).__name__})"
            raise RipostError(f"Ripost injoignable ({path}) : {e}") from e
        self.last_ok = time.monotonic()
        return json.loads(raw or b"{}")

    # Événements : file sur disque, vidée par lots
    def queue(self, events: List[Dict[str, Any]]) -> None:
        with self.lock:
            lines = self._read() + [json.dumps(e, default=str) for e in events]
            self._write(lines[-SPOOL_MAX:])

    def flush(self) -> int:
        """Envoie les événements en attente ; rend le nombre envoyé"""
        sent = 0
        while True:
            with self.lock:
                lines = self._read()
            if not lines:
                return sent
            batch = lines[:BATCH]
            self.post("events", {"events": [json.loads(line) for line in batch]})
            with self.lock:
                self._write(self._read()[len(batch):])
            sent += len(batch)

    def pending(self) -> int:
        with self.lock:
            return len(self._read())

    def _read(self) -> List[str]:
        try:
            with open(self.spool, encoding="utf-8") as f:
                return [line.rstrip("\n") for line in f if line.strip()]
        except FileNotFoundError:
            return []

    def _write(self, lines: List[str]) -> None:
        tmp = f"{self.spool}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.writelines(line + "\n" for line in lines)
        os.replace(tmp, self.spool)
