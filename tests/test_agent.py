import json
import threading
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from ripost_agent.client import Client, RipostError
from ripost_agent.config import Config
from ripost_agent.main import Agent, make_handler


class FakeKube:
    def version(self):
        return "v1.32"

    def namespaces(self):
        return ["app"]

    def state(self):
        return {"pods": [], "deployments": [], "cronjobs": [], "jobs": [], "missing": ["metrics-server"]}

    def trivy(self):
        return None


class FakeClient(Client):
    def __init__(self, spool_dir, fail=False):
        super().__init__("https://ripost.test", "ra_x", spool_dir)
        self.sent, self.fail = [], fail

    def post(self, path, body):
        if self.fail:
            raise RipostError("injoignable")
        self.sent.append((path, body))
        return {"ok": True}


def test_evenements_gardes_tant_que_ripost_est_injoignable(tmp_path):
    client = FakeClient(str(tmp_path), fail=True)
    client.queue([{"n": i} for i in range(3)])
    with pytest.raises(RipostError):
        client.flush()
    assert client.pending() == 3
    client.fail = False
    assert client.flush() == 3 and client.pending() == 0
    assert client.sent[0] == ("events", {"events": [{"n": 0}, {"n": 1}, {"n": 2}]})


def test_releves_envoyes(tmp_path):
    client = FakeClient(str(tmp_path))
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path)), kube=FakeKube(), client=client)
    agent.run_state()
    agent.run_images()
    agent.heartbeat()
    paths = [p for p, _ in client.sent]
    assert paths == ["findings", "heartbeat"]           # pas de Trivy Operator : rien pour les images
    assert client.sent[0][1] == {"collector": "state", "observations": [], "missing": ["metrics-server"]}
    assert client.sent[1][1]["collectors"]["images"]["trivy_operator"] is False


def test_point_d_entree_falco(tmp_path):
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path), falco_token="f"), kube=FakeKube(),
                  client=FakeClient(str(tmp_path)))
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/falco"

    def post(token):
        req = urllib.request.Request(url, data=json.dumps({"rule": "r", "priority": "Notice"}).encode(),
                                     headers={"X-Ripost-Token": token, "Content-Type": "application/json"})
        try:
            return urllib.request.urlopen(req).status
        except urllib.error.HTTPError as e:
            return e.code
    assert post("mauvais") == 401
    assert post("f") == 202
    assert agent.client.pending() == 1
    # Erreurs des applications : leur propre jeton, absent ici
    req = urllib.request.Request(url.replace("/falco", "/logs"),
                                 data=json.dumps({"error_id": "e", "exception": {"type": "X"}}).encode(),
                                 headers={"Content-Type": "application/json"})
    assert urllib.request.urlopen(req).status == 202
    assert agent.client.pending() == 2 and agent.health["logs"]["received"] == 1
    server.shutdown()


def test_ripost_muet_l_agent_previent_seul(tmp_path, monkeypatch):
    import ripost_agent.main as main
    clock = [1000.0]
    monkeypatch.setattr(main.time, "monotonic", lambda: clock[0])
    client = FakeClient(str(tmp_path))
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path), cluster="prod", fallback_webhooks=["https://hook"],
                         fallback_after=900), kube=FakeKube(), client=client)
    sent = []
    monkeypatch.setattr(agent, "_fallback", lambda text: sent.append(text) or True)
    client.last_ok = 1000.0
    clock[0] = 1000.0 + 899
    agent.watch_ripost()
    assert sent == []
    clock[0] = 1000.0 + 960
    client.last_error = "HTTP 502 sur events"
    agent.watch_ripost()
    agent.watch_ripost()                      # une seule fois
    assert len(sent) == 1 and "depuis 16 min" in sent[0] and "HTTP 502" in sent[0]
    client.last_ok = clock[0]                 # Ripost répond de nouveau
    agent.watch_ripost()
    assert len(sent) == 2 and "de nouveau" in sent[1]


def test_lecture_des_erreurs_relayee(tmp_path):
    client = FakeClient(str(tmp_path))
    asked = []
    client.post = lambda path, body: asked.append(path) or {"errors": []}
    agent = Agent(Config(token="ra_x", ingest_token="cle", spool_dir=str(tmp_path)), kube=FakeKube(), client=client)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        req = urllib.request.Request(f"{base}/errors?user_id=7&limit=5", headers={"X-Ripost-Token": "cle"})
        assert json.loads(urllib.request.urlopen(req).read()) == {"errors": []}
        urllib.request.urlopen(urllib.request.Request(f"{base}/errors/e%2F1", headers={"X-Ripost-Token": "cle"}))
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(f"{base}/errors?user_id=7")
        assert refused.value.code == 401
        with pytest.raises(urllib.error.HTTPError) as bad:
            urllib.request.urlopen(urllib.request.Request(f"{base}/errors?user_id=x", headers={"X-Ripost-Token": "cle"}))
        assert bad.value.code == 400
    finally:
        server.shutdown()
    assert asked == ["errors?user_id=7&minutes=240&limit=5", "errors/e%2F1"]
