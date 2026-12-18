import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import ripost_agent.main as main
from ripost_agent import honeypot
from ripost_agent.config import Config
from ripost_agent.main import Agent, make_handler

from test_agent import FakeClient, FakeKube

VISIT = {"at": "2026-12-18T01:00:00Z", "token": "d042433a2f61", "ip": "45.10.20.5", "method": "GET",
         "host": "berlioz.ai", "path": "/.env", "user_agent": "zgrab", "kind": "hit"}


def serve(agent):
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    return urllib.request.urlopen(req).status


def test_visite_du_piege_puis_dns_complete(tmp_path):
    client = FakeClient(str(tmp_path))
    agent = Agent(Config(token="ra_x", honeypot_token="piege", spool_dir=str(tmp_path), cluster="legal-prod"),
                  kube=FakeKube(), client=client)
    server, base = serve(agent)
    try:
        with pytest.raises(urllib.error.HTTPError) as refused:
            post(f"{base}/honeypot", VISIT)
        assert refused.value.code == 401
        assert post(f"{base}/honeypot", VISIT, {"X-Honeypot-Token": "piege"}) == 202
        # Résolution DNS du faux hôte, envoyée sans adresse par la tâche de l'application
        assert post(f"{base}/security-events", {"event_id": "honeypot-dns-mysql-d042433a2f61.internal.berlioz.ai",
                                                "event_type": "HONEYPOT_DNS", "details": {"jeton": "d042433a2f61",
                                                                                          "resolver": "3.139.136.202"}}) == 202
    finally:
        server.shutdown()
    client.flush()
    events = {e["event_type"]: e for _, b in client.sent for e in b["events"]}
    assert events["HONEYPOT_HIT"]["event_id"] == "honeypot-hit-d042433a2f61"
    assert events["HONEYPOT_HIT"]["ip"] == "45.10.20.5" and events["HONEYPOT_HIT"]["details"]["path"] == "/.env"
    assert events["HONEYPOT_DNS"]["ip"] == "45.10.20.5"          # le visiteur, jamais le résolveur


def test_piege_ferme_sans_jeton_configure(tmp_path):
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path)), kube=FakeKube(), client=FakeClient(str(tmp_path)))
    server, base = serve(agent)
    try:
        with pytest.raises(urllib.error.HTTPError) as closed:
            post(f"{base}/honeypot", VISIT, {"X-Honeypot-Token": ""})
        assert closed.value.code == 404
    finally:
        server.shutdown()


def test_jetons_gardes_sept_jours(tmp_path):
    tokens = honeypot.Tokens(str(tmp_path / "t.json"))
    now = datetime(2026, 12, 18, tzinfo=timezone.utc)
    tokens.remember("a", "1.1.1.1", now - timedelta(days=8))
    tokens.remember("b", "2.2.2.2", now)
    assert tokens.visitor("a") is None and tokens.visitor("b") == "2.2.2.2"


def test_crochets_d_erreur(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(main, "_call_hook", lambda hook, summary: calls.append((hook["name"], summary))
                        or main._hooks_running.release())
    hooks = [{"name": "assistant", "url": "http://assistant/api/v1/conversations/error-notification"}]
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path), error_hooks=hooks), kube=FakeKube(),
                  client=FakeClient(str(tmp_path)))
    base = {"error_id": "e-1", "microservice": "iassist", "exception": {"type": "KeyError"},
            "request": {"path": "/api/x"}}
    agent.receive("logs", {**base, "user_id": 7, "response": {"status_code": 500}})
    agent.receive("logs", {**base, "error_id": "e-2", "user_id": 7, "response": {"status_code": 404}})   # 4xx
    agent.receive("logs", {**base, "error_id": "e-3", "response": {"status_code": 500}})                 # sans utilisateur
    agent.receive("logs", {**base, "error_id": "e-4", "user_id": 8})                                      # hors requête
    import time
    time.sleep(0.2)
    assert [s["error_id"] for _, s in calls] == ["e-1", "e-4"]
    assert calls[0][1] == {"error_id": "e-1", "user_id": 7, "microservice": "iassist", "status_code": 500,
                           "error_category": None, "request_path": "/api/x"}
