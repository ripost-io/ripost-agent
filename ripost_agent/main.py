"""
Boucle de l'agent : signal de vie (1 min), état du cluster (5 min), failles
des images (1 h), événements reçus (Falco) envoyés dès que possible.

Point d'entrée HTTP local (port 8080, jamais exposé hors du cluster) :
- GET  /healthz          : sonde de vie ;
- POST /falco            : alertes de falcosidekick ;
- POST /logs             : erreurs des applications ;
- POST /security-events  : événements de sécurité des applications.
Jeton X-Ripost-Token exigé s'il est réglé (RIPOST_FALCO_TOKEN pour Falco,
RIPOST_INGEST_TOKEN pour les applications).
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

from . import __version__, events, falco, state
from .client import Client, RipostError
from .config import Config

log = logging.getLogger("ripost-agent")
MAX_BODY = 1024 * 1024
ROUTES = {"/falco": "falco", "/logs": "logs", "/security-events": "security"}


class Agent:
    def __init__(self, config: Config, kube=None, client=None):
        self.config = config
        self.client = client or Client(config.url, config.token, config.spool_dir)
        if kube is None:
            from .kube import Kube
            kube = Kube(config.watched)
        self.kube = kube
        self.stop = threading.Event()
        self.health: Dict[str, Any] = {"state": {}, "images": {}, "falco": {"received": 0, "last_at": None},
                                       "logs": {"received": 0, "last_at": None},
                                       "security": {"received": 0, "last_at": None}}

    # -- passages
    def heartbeat(self) -> None:
        self.client.post("heartbeat", {
            "agent_version": __version__, "cluster": self.config.cluster,
            "kubernetes_version": self.kube.version(), "namespaces": self.kube.namespaces(),
            "settings": {"registries": self.config.registries, "state_every": self.config.state_every,
                         "images_every": self.config.images_every,
                         "falco_token": bool(self.config.falco_token),
                         "ingest_token": bool(self.config.ingest_token)},
            "collectors": self.health, "pending_events": self.client.pending()})

    def run_state(self) -> None:
        data = self.kube.state()
        observations = state.collect(data, datetime.now(timezone.utc), self.config.registries,
                                     self.config.no_probe_annotations)
        result = self.client.post("findings", {"collector": "state", "observations": observations,
                                               "missing": data.get("missing", [])})
        self.health["state"] = {"at": _now(), "observations": len(observations), "result": result}

    def run_images(self) -> None:
        found = self.kube.trivy()
        if found is None:
            self.health["images"] = {"at": _now(), "trivy_operator": False}
            return
        result = self.client.post("findings", {"collector": "images", **found})
        self.health["images"] = {"at": _now(), "trivy_operator": True,
                                 "vulnerabilities": len(found["vulnerabilities"]),
                                 "secrets": len(found["secrets"]), "result": result}

    def receive(self, source: str, payload: Any) -> bool:
        if source == "falco":
            # Le nom d'hôte d'un pod est son nom
            event = falco.normalize(payload, own_pod=os.getenv("HOSTNAME", ""))
        elif source == "logs":
            event = events.error(payload)
        else:
            event = events.security(payload)
        if event is None:
            return False
        self.client.queue([event])
        self.health[source] = {"received": self.health[source]["received"] + 1, "last_at": _now()}
        return True

    # -- ordonnancement
    def loop(self) -> None:
        tasks = [(self.heartbeat, self.config.heartbeat_every), (self.run_state, self.config.state_every),
                 (self.run_images, self.config.images_every), (self.client.flush, 10)]
        due = {fn: 0.0 for fn, _ in tasks}
        while not self.stop.is_set():
            for fn, every in tasks:
                if time.monotonic() >= due[fn]:
                    try:
                        fn()
                    except RipostError as e:
                        log.warning("%s : %s", fn.__name__, e)
                    except Exception:  # noqa: BLE001 — un collecteur en échec n'arrête pas les autres
                        log.exception("%s en échec", fn.__name__)
                        if fn in (self.run_state, self.run_images):
                            self.health["state" if fn == self.run_state else "images"]["error"] = _now()
                    due[fn] = time.monotonic() + every
            self.stop.wait(2)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_handler(agent: Agent):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # pas de journal par requête
            pass

        def _reply(self, code: int, body: Dict[str, Any]) -> None:
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/healthz":
                return self._reply(200, {"ok": True, "version": __version__})
            self._reply(404, {"error": "not_found"})

        def do_POST(self):
            source = ROUTES.get(self.path)
            if source is None:
                return self._reply(404, {"error": "not_found"})
            expected = agent.config.falco_token if source == "falco" else agent.config.ingest_token
            if expected and not hmac.compare_digest(self.headers.get("X-Ripost-Token", ""), expected):
                return self._reply(401, {"error": "token"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._reply(413 if length > MAX_BODY else 400, {"error": "body"})
            try:
                payload = json.loads(self.rfile.read(length))
            except ValueError:
                return self._reply(400, {"error": "json"})
            accepted = agent.receive(source, payload)
            self._reply(202 if accepted else 400, {"accepted": accepted})
    return Handler


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    config = Config.from_env()
    if not config.token:
        log.error("RIPOST_TOKEN manquant")
        return 2
    agent = Agent(config)
    server = ThreadingHTTPServer(("0.0.0.0", config.listen_port), make_handler(agent))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: agent.stop.set())
    log.info("ripost-agent %s : cluster %s, envoi vers %s", __version__, config.cluster or "?", config.url)
    agent.loop()
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
