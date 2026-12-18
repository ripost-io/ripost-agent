"""
Boucle de l'agent : signal de vie (1 min), état du cluster (5 min), failles
des images (1 h), journaux de l'ingress (1 min), événements reçus (Falco,
applications) envoyés dès que possible.

Point d'entrée HTTP local (port 8080, jamais exposé hors du cluster) :
- GET  /healthz          : sonde de vie ;
- POST /falco            : alertes de falcosidekick ;
- POST /logs             : erreurs des applications ;
- POST /security-events  : événements de sécurité des applications ;
- POST /honeypot         : visites du piège de l'application (X-Honeypot-Token) ;
- POST /api/<projet>/envelope/ et /api/<projet>/store/ : SDK Sentry ;
- GET  /errors/<error_id> et /errors?user_id= : erreurs du site lues dans
  Ripost (assistant technique d'une application), au travers de l'agent.
Jeton X-Ripost-Token exigé s'il est réglé (RIPOST_FALCO_TOKEN pour Falco,
RIPOST_INGEST_TOKEN pour les applications ; pour Sentry, c'est la clé du DSN).
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import signal
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import __version__, actions, events, falco, honeypot, ingress, previews, reflexes, sentry, state
from .client import Client, RipostError
from .config import Config

log = logging.getLogger("ripost-agent")
MAX_BODY = 1024 * 1024
ROUTES = {"/falco": "falco", "/logs": "logs", "/security-events": "security", "/honeypot": "honeypot"}
HOOK_TIMEOUT = 5
_hooks_running = threading.BoundedSemaphore(8)
SENTRY_ROUTE = re.compile(r"^/api/\d+/(envelope|store)/?$")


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
                                       "honeypot": {"received": 0, "last_at": None},
                                       "logs": {"received": 0, "last_at": None},
                                       "security": {"received": 0, "last_at": None},
                                       "sentry": {"received": 0, "last_at": None}, "ingress": {}}
        self.started = time.monotonic()
        self.ripost_silent = False
        self.window = ingress.Window(config.cluster or "cluster")
        self.reader = ingress.LogReader(kube, config.ingress_every)
        self.patterns = ingress.compile_patterns(config.log_patterns)
        # Configuration fautive : réflexes coupés et erreur signalée, l'agent continue
        self.reflexes_error = None
        self.executor = actions.Executor(kube, config.actions)
        self.previews = previews.Previews(kube, config.previews)
        self.pending_path = os.path.join(config.spool_dir, "proposals.json")
        self.tokens = honeypot.Tokens(os.path.join(config.spool_dir, "honeypot-tokens.json"))
        try:
            rules = reflexes.compile_rules(config.reflexes, self.executor.enabled)
        except (reflexes.RuleError, ValueError) as e:
            log.error("réflexes désactivés : %s", e)
            self.reflexes_error, rules = str(e)[:500], []
        self.reflexes = reflexes.Reflexes(rules, config.cluster or "cluster")

    # -- passages
    def heartbeat(self) -> None:
        self.client.post("heartbeat", {
            "agent_version": __version__, "cluster": self.config.cluster,
            "kubernetes_version": self.kube.version(), "namespaces": self.kube.namespaces(),
            "settings": {"registries": self.config.registries, "state_every": self.config.state_every,
                         "images_every": self.config.images_every,
                         "falco_token": bool(self.config.falco_token),
                         "fallback_webhooks": len(self.config.fallback_webhooks),
                         "ingest_token": bool(self.config.ingest_token),
                         "ingress_sources": [f"{s['namespace']}/{s.get('selector') or '*'}"
                                             for s in self.config.ingress_sources],
                         "log_patterns": [p["name"] for p in self.patterns],
                         "reflexes": self.reflexes.summary(), "reflexes_error": self.reflexes_error,
                         "previews": self.previews.describe() if self.previews.enabled else None},
            "collectors": self.health, "pending_events": self.client.pending()})

    def run_state(self) -> None:
        data = self.kube.state()
        observations = state.collect(data, datetime.now(timezone.utc), self.config.registries,
                                     self.config.no_probe_annotations)
        result = self.client.post("findings", {"collector": "state", "observations": observations,
                                               "missing": data.get("missing", [])})
        self.handle(self.reflexes.observe_state(observations))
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

    def watch_ripost(self) -> None:
        """Ripost muet depuis `fallback_after` : l'agent prévient lui-même, une
        fois, puis au retour"""
        if not self.config.fallback_webhooks:
            return
        last = self.client.last_ok or self.started
        silent = time.monotonic() - last >= self.config.fallback_after
        if silent == self.ripost_silent:
            return
        name = self.config.cluster or "cluster"
        if silent:
            minutes = int((time.monotonic() - last) // 60)
            text = (f":rotating_light: ripost-agent ({name}) : Ripost ne reçoit plus rien depuis {minutes} min "
                    f"({self.client.last_error or 'aucune réponse'}). Les événements attendent sur l'agent.")
        else:
            text = f":white_check_mark: ripost-agent ({name}) : Ripost reçoit de nouveau."
        if self._fallback(text):
            self.ripost_silent = silent

    def _fallback(self, text: str) -> bool:
        sent = False
        for url in self.config.fallback_webhooks:
            request = urllib.request.Request(url, data=json.dumps({"text": text}).encode(), method="POST",
                                             headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(request, timeout=10):
                    sent = True
            except Exception as e:  # noqa: BLE001
                log.warning("webhook de secours injoignable (%s)", type(e).__name__)
        return sent

    def run_ingress(self) -> None:
        if not self.config.ingress_sources and not self.patterns:
            return
        result = ingress.collect(self.reader, self.window, self.config.ingress_sources, self.patterns)
        if result["events"]:
            self.client.queue(result["events"])
            for event in result["events"]:
                self.reflexes.add(event)
        self.health["ingress"] = {"at": _now(), "lines": result["lines"], "access": result["access"],
                                  "matches": result["matches"], "events": len(result["events"])}

    def run_reflexes(self) -> None:
        self.handle(self.reflexes.evaluate())
        now = datetime.now(timezone.utc)
        try:
            expired = self.executor.expire_bans(now)
        except Exception as e:  # noqa: BLE001
            log.warning("bannissements échus non retirés (%s)", type(e).__name__)
            expired = []
        if expired:
            self.client.queue([{"type": "security", "event_id": f"unban-{now.strftime('%Y%m%d%H%M')}",
                                "timestamp": now.isoformat(), "microservice": "ripost-agent",
                                "event_type": "REFLEX_EXPIRED", "outcome": "success",
                                "details": {"action": "ban_ip", "cibles levées": expired, "source": "agent"}}])
        self.health["reflexes"] = {"at": _now(), "rules": len(self.reflexes.rules), **self.reflexes.stats,
                                   "pending": len(self._pending())}

    def handle(self, decisions) -> None:
        """Décisions des réflexes : auto exécutées, propositions gardées, toutes rapportées"""
        if not decisions:
            return
        pending = self._pending()
        for d in decisions:
            if d["event_type"] == "REFLEX_AUTO":
                self._execute(d)
            elif d["event_type"] == "REFLEX_PROPOSED":
                pending[d["event_id"]] = d
        self._save_pending(pending)
        self.client.queue(decisions)

    def _execute(self, decision, approved_by: Optional[str] = None) -> Dict[str, Any]:
        d = decision["details"]
        now = datetime.now(timezone.utc)
        try:
            result, ok = self.executor.run(d["action"], d["cible"], d, now), True
        except Exception as e:  # noqa: BLE001 — un échec est rapporté, jamais retenté seul
            result, ok = f"{type(e).__name__}: {e}"[:300], False
        log.info("réflexe %s sur %s : %s", d.get("réflexe"), d.get("cible"), result)
        decision["event_type"] = "REFLEX_EXECUTED" if ok else "REFLEX_FAILED"
        decision["outcome"] = "success" if ok else "failure"
        d["résultat"] = result
        d["exécuté le"] = now.isoformat()
        if approved_by:
            d["approuvé par"] = approved_by
        return decision

    def run_previews(self) -> None:
        """Préprod des correctifs : ordres de Ripost, puis suivi des essais en cours"""
        if not self.previews.enabled:
            return
        now = datetime.now(timezone.utc)
        events = []
        for order in (self.client.get("previews").get("orders") or [])[:10]:
            if isinstance(order, dict):
                events += self.previews.order(order, now)
        events += self.previews.tick(now)
        for e in events:
            log.info("préprod %s : %s %s", e["details"].get("preview"), e["event_type"], e["details"].get("résultat"))
        if events:
            self.client.queue(events)

    def run_approvals(self) -> None:
        """Propositions approuvées dans Ripost : exécutées si elles viennent bien d'ici"""
        pending = self._pending()
        if not pending:
            return
        now = datetime.now(timezone.utc)
        for event_id, d in list(pending.items()):
            if datetime.fromisoformat(d["timestamp"]) < now - reflexes.KEEP:
                del pending[event_id]          # proposition expirée sans réponse
        approved = self.client.get("approvals").get("approved") or []
        done = []
        for item in approved:
            decision = pending.pop(item.get("event_id"), None)
            if decision is None:
                continue                       # inconnue ici : Ripost ne peut pas inventer d'action
            result = self._execute(dict(decision, details=dict(decision["details"])), item.get("by") or "?")
            result["event_id"] = "exe-" + decision["event_id"][4:]
            result["details"]["décision"] = decision["event_id"]
            done.append(result)
        self._save_pending(pending)
        if done:
            self.client.queue(done)

    def _pending(self) -> Dict[str, Any]:
        try:
            with open(self.pending_path, encoding="utf-8") as f:
                return json.load(f)
        except (FileNotFoundError, ValueError):
            return {}

    def _save_pending(self, pending: Dict[str, Any]) -> None:
        tmp = f"{self.pending_path}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(pending, f)
        os.replace(tmp, self.pending_path)

    def receive_sentry(self, store: bool, body: bytes, encoding: Optional[str], auth: Optional[str],
                       query_key: Optional[str]) -> Tuple[int, Dict[str, Any]]:
        """Envoi d'un SDK Sentry → erreurs ; (code HTTP, réponse)"""
        expected = self.config.ingest_token
        key = sentry.sentry_key_from(auth, query_key)
        # Corps compressé : clé vérifiée avant de décompresser (un inconnu
        # n'atteint pas le décodeur)
        checked = False
        if expected and (key or sentry.is_compressed(encoding)):
            if not key or not hmac.compare_digest(key, expected):
                return 401, {"detail": "clé du DSN invalide"}
            checked = True
        try:
            data = sentry.decode_body(body, encoding)
        except sentry.BodyTooLarge as e:
            return 413, {"detail": str(e)}
        except sentry.EnvelopeError as e:
            return 400, {"detail": str(e)}
        if expected and not checked:
            key = None if store else sentry.sentry_key_from(None, None, sentry.envelope_dsn(data))
            if not key or not hmac.compare_digest(key, expected):
                return 401, {"detail": "clé du DSN invalide"}
        try:
            if store:
                found = [sentry.event_from_store(data)]
                event_id = sentry.event_id_of(found[0])
            else:
                event_id, found, _ignored = sentry.events_from_envelope(data)
        except sentry.EnvelopeError as e:
            return 400, {"detail": str(e)}
        queued = []
        for item in found:
            try:
                event = events.error(sentry.event_to_ingest(item))
            except Exception as e:  # noqa: BLE001 — événement inattendu : ignoré, pas de 500 côté SDK
                log.info("événement Sentry non converti (%s)", type(e).__name__)
                continue
            if event:
                queued.append(event)
        if queued:
            self.client.queue(queued)
            self.health["sentry"] = {"received": self.health["sentry"]["received"] + len(queued), "last_at": _now()}
        if event_id is None and queued:
            event_id = queued[0]["payload"]["additional_context"]["event_id"]
        return 200, {"id": event_id}

    def read_errors(self, path: str, query: Dict[str, List[str]]) -> Tuple[int, Dict[str, Any]]:
        """Relais en lecture vers Ripost : erreurs du seul site de l'agent"""
        try:
            if path == "/errors":
                user_id = int((query.get("user_id") or [""])[0])
                minutes = int((query.get("minutes") or ["240"])[0])
                limit = int((query.get("limit") or ["10"])[0])
                return 200, self.client.get(f"errors?user_id={user_id}&minutes={minutes}&limit={limit}")
            error_id = quote(unquote(path[len("/errors/"):])[:100], safe="")
            if not error_id:
                return 400, {"error": "error_id"}
            return 200, self.client.get(f"errors/{error_id}")
        except ValueError:
            return 400, {"error": "user_id, minutes et limit sont des entiers"}
        except RipostError as e:
            return (404 if "HTTP 404" in str(e) else 502), {"error": str(e)[:200]}

    def call_hooks(self, error: Dict[str, Any]) -> int:
        """Prévient les applications déclarées d'une erreur reçue (hors du chemin de la réponse)"""
        response = error.get("response") if isinstance(error.get("response"), dict) else {}
        status_code = response.get("status_code")
        user_id = error.get("user_id")
        summary = {"error_id": error.get("error_id"), "user_id": user_id, "microservice": error.get("microservice"),
                   "status_code": status_code, "error_category": error.get("error_category"),
                   "request_path": (error.get("request") or {}).get("path") if isinstance(error.get("request"), dict)
                   else None}
        called = 0
        for hook in self.config.error_hooks:
            if hook.get("require_user", True) and user_id is None:
                continue
            minimum = hook.get("min_status", 500)
            if minimum and status_code is not None and int(status_code) < int(minimum):
                continue
            if not _hooks_running.acquire(blocking=False):
                log.warning("crochet %s : trop d'appels en cours, erreur non signalée", hook.get("name"))
                continue
            threading.Thread(target=_call_hook, args=(hook, summary), daemon=True).start()
            called += 1
        return called

    def receive(self, source: str, payload: Any) -> bool:
        if source == "falco":
            # Le nom d'hôte d'un pod est son nom
            event = falco.normalize(payload, own_pod=os.getenv("HOSTNAME", ""))
        elif source == "logs":
            event = events.error(payload)
            if event and self.config.error_hooks:
                self.call_hooks(event["payload"])
        elif source == "honeypot":
            event = honeypot.normalize(payload, self.config.cluster or "cluster")
            if event:
                self.tokens.remember(event["details"]["jeton"], event.get("ip"))
        elif (self.config.ingress_sources and isinstance(payload, dict)
              and payload.get("microservice") == "ingress"):
            # L'agent lit l'ingress lui-même : un relevé fait ailleurs serait compté deux fois
            self.health["security"]["ingress_ignored"] = self.health["security"].get("ingress_ignored", 0) + 1
            return True
        else:
            event = events.security(payload)
            if event:
                event = self.tokens.enrich(event)
        if event is None:
            return False
        self.client.queue([event])
        if source in ("security", "honeypot"):
            self.reflexes.add(event)
        self.health[source] = {**self.health[source], "received": self.health[source]["received"] + 1,
                               "last_at": _now()}
        return True

    # -- ordonnancement
    def loop(self) -> None:
        tasks = [(self.heartbeat, self.config.heartbeat_every), (self.run_state, self.config.state_every),
                 (self.run_images, self.config.images_every), (self.run_ingress, self.config.ingress_every),
                 (self.run_reflexes, 60), (self.run_approvals, 60), (self.run_previews, 30), (self.client.flush, 10),
                 (self.watch_ripost, 60)]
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
                        name = {self.run_state: "state", self.run_images: "images",
                                self.run_ingress: "ingress"}.get(fn)
                        if name:
                            self.health[name]["error"] = _now()
                    due[fn] = time.monotonic() + every
            self.stop.wait(2)


def _call_hook(hook: Dict[str, Any], summary: Dict[str, Any]) -> None:
    try:
        request = urllib.request.Request(hook["url"], data=json.dumps(summary).encode(), method="POST",
                                         headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=HOOK_TIMEOUT):
            pass
    except Exception as e:  # noqa: BLE001
        log.info("crochet %s : appel impossible (%s)", hook.get("name"), type(e).__name__)
    finally:
        _hooks_running.release()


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
            parts = urlsplit(self.path)
            if parts.path == "/errors" or parts.path.startswith("/errors/"):
                expected = agent.config.ingest_token
                if expected and not hmac.compare_digest(self.headers.get("X-Ripost-Token", ""), expected):
                    return self._reply(401, {"error": "token"})
                code, body = agent.read_errors(parts.path, parse_qs(parts.query))
                return self._reply(code, body)
            self._reply(404, {"error": "not_found"})

        def _sentry(self, store: bool, query: str):
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._reply(413 if length > MAX_BODY else 400, {"detail": "corps"})
            query_key = (parse_qs(query).get("sentry_key") or [None])[0]
            code, body = agent.receive_sentry(
                store, self.rfile.read(length), self.headers.get("Content-Encoding"),
                self.headers.get("X-Sentry-Auth") or self.headers.get("Authentication"), query_key)
            self._reply(code, body)

        def do_POST(self):
            parts = urlsplit(self.path)
            sentry_route = SENTRY_ROUTE.match(parts.path)
            if sentry_route:
                return self._sentry(sentry_route.group(1) == "store", parts.query)
            source = ROUTES.get(self.path)
            if source is None:
                return self._reply(404, {"error": "not_found"})
            if source == "honeypot":
                expected = agent.config.honeypot_token
                if not expected:
                    return self._reply(404, {"error": "not_found"})
                if not hmac.compare_digest(self.headers.get("X-Honeypot-Token", ""), expected):
                    return self._reply(401, {"error": "token"})
            else:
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
