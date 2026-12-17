import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from ripost_agent import actions
from ripost_agent.config import Config
from ripost_agent.main import Agent

from test_agent import FakeClient, FakeKube

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
SETTINGS = {"ban_ip": {"enabled": True, "namespace": "app", "ingressRoute": "ripost-ip-bans"},
            "restart": {"enabled": True}, "raise_memory": {"enabled": True}, "rerun_cronjob": {"enabled": True},
            "app": [{"name": "deactivate-users", "url": "http://auth/api/internal/security/deactivate-users",
                     "secret": {"namespace": "app", "name": "ripost-agent-auth", "key": "key"},
                     "params": {"user_ids": "user_id", "reason": "raison"}, "body": {"dry_run": False}}]}


class FakeApi:
    def __init__(self):
        self.route = {"metadata": {"name": "ripost-ip-bans", "annotations": {}},
                      "spec": {"routes": [{"match": actions.ban_match([])}]}}
        self.calls = []

    # traefik
    def get_namespaced_custom_object(self, group, version, ns, plural, name):
        return json.loads(json.dumps(self.route))

    def replace_namespaced_custom_object(self, group, version, ns, plural, name, body):
        self.route = body

    # apps
    def patch_namespaced_deployment(self, name, ns, body):
        self.calls.append(("patch", ns, name, body))

    def read_namespaced_deployment(self, name, ns):
        return SimpleNamespace(spec=SimpleNamespace(template=SimpleNamespace(spec=SimpleNamespace(
            containers=[SimpleNamespace(name="web")]))))

    # batch
    def read_namespaced_cron_job(self, name, ns):
        return SimpleNamespace(metadata=SimpleNamespace(uid="u-1"),
                               spec=SimpleNamespace(job_template=SimpleNamespace(spec={"template": {"spec": {}}})))

    def create_namespaced_job(self, ns, body):
        self.calls.append(("job", ns, body))

    def sanitize_for_serialization(self, value):
        return value


class ActionKube(FakeKube):
    def __init__(self):
        self.api_obj = FakeApi()
        self.custom = self.apps = self.batch = self.api = self.api_obj

    def secret_value(self, ns, name, key):
        assert (ns, name, key) == ("app", "ripost-agent-auth", "key")
        return "cle-inter-services"


def test_bannir_puis_lever_a_l_echeance():
    kube = ActionKube()
    ex = actions.Executor(kube, SETTINGS)
    ex.ban_ip("45.10.20.5", 24, NOW)
    ex.ban_ip("2a01:e0a::1", 1, NOW)
    route = kube.api_obj.route
    assert route["spec"]["routes"][0]["match"] == "ClientIP(`2a01:e0a::1/128`) || ClientIP(`45.10.20.5/32`)"
    assert ex.expire_bans(NOW + timedelta(hours=2)) == ["2a01:e0a::1/128"]
    assert kube.api_obj.route["spec"]["routes"][0]["match"] == "ClientIP(`45.10.20.5/32`)"
    ex.expire_bans(NOW + timedelta(hours=25))
    assert kube.api_obj.route["spec"]["routes"][0]["match"] == f"ClientIP(`{actions.NEVER}`)"


def test_redemarrer_memoire_relancer():
    kube = ActionKube()
    ex = actions.Executor(kube, SETTINGS)
    ex.run("restart", "app/Deployment/api/api", {}, NOW)
    ex.run("raise_memory", "app/Deployment/api/web", {"nouvelle limite": "3072Mi"}, NOW)
    ex.run("rerun_cronjob", "app/CronJob/sync", {}, NOW)
    kinds = [c[0] for c in kube.api_obj.calls]
    assert kinds == ["patch", "patch", "job"]
    assert kube.api_obj.calls[1][3]["spec"]["template"]["spec"]["containers"] == [
        {"name": "web", "resources": {"limits": {"memory": "3072Mi"}}}]
    job = kube.api_obj.calls[2][2]
    assert job["metadata"]["name"] == "sync-ripost-12181000" and job["metadata"]["ownerReferences"][0]["uid"] == "u-1"


def test_action_non_activee_refusee():
    ex = actions.Executor(ActionKube(), {"restart": {"enabled": False}})
    try:
        ex.run("restart", "app/Deployment/api", {}, NOW)
    except actions.ActionError as e:
        assert "non activée" in str(e)
    else:
        raise AssertionError("aurait dû être refusée")


def test_action_de_l_application(monkeypatch):
    sent = {}

    class Response:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def urlopen(request, timeout):
        sent["url"], sent["headers"], sent["body"] = request.full_url, dict(request.header_items()), json.loads(request.data)
        return Response()
    monkeypatch.setattr(actions.urllib.request, "urlopen", urlopen)
    ex = actions.Executor(ActionKube(), SETTINGS)
    out = ex.run("app:deactivate-users", "fp-A", {"user_id": ["1", "2", "3"], "raison": "campagne", "cible": "fp-A"}, NOW)
    assert out == "deactivate-users : HTTP 200"
    assert sent["body"] == {"dry_run": False, "user_ids": ["1", "2", "3"], "reason": "campagne"}
    assert sent["headers"]["Authorization"] == "cle-inter-services"


LEGAL_BAN = {"name": "bannir", "action": "ban_ip", "max_per_hour": 1, "triggers": [
    {"event_types": ["HONEYPOT_CANARY"], "window_minutes": 15, "threshold": 1, "reason": "leurre"}]}


def agent(tmp_path, mode):
    kube = ActionKube()
    client = FakeClient(str(tmp_path))
    a = Agent(Config(token="ra_x", spool_dir=str(tmp_path), cluster="legal-prod", actions=SETTINGS,
                     reflexes=[{**LEGAL_BAN, "mode": mode}]), kube=kube, client=client)
    return a, kube, client


def canary(a, ip, n):
    a.receive("security", {"event_id": f"h{n}", "event_type": "HONEYPOT_CANARY", "ip": ip,
                           "timestamp": datetime.now(timezone.utc).isoformat()})


def test_auto_execute_dans_le_plafond(tmp_path):
    a, kube, client = agent(tmp_path, "auto")
    canary(a, "45.10.20.5", 1)
    canary(a, "45.10.20.6", 2)
    a.run_reflexes()
    client.flush()
    reflex = [e for _, b in client.sent if _ == "events" for e in b["events"] if e["event_type"].startswith("REFLEX")]
    assert sorted(e["event_type"] for e in reflex) == ["REFLEX_CAPPED", "REFLEX_EXECUTED"]
    assert "45.10.20.5/32" in kube.api_obj.route["spec"]["routes"][0]["match"]
    assert "45.10.20.6" not in kube.api_obj.route["spec"]["routes"][0]["match"]


def test_validation_seulement_ce_qui_a_ete_propose_ici(tmp_path):
    a, kube, client = agent(tmp_path, "validation")
    canary(a, "45.10.20.5", 1)
    a.run_reflexes()
    proposed = next(iter(a._pending()))
    approvals = {"approved": [{"event_id": "rfx-inventee", "by": "x"}, {"event_id": proposed, "by": "Matthieu"}]}
    client.post = lambda path, body: approvals if path == "approvals" else client.sent.append((path, body)) or {}
    a.run_approvals()
    assert a._pending() == {}
    assert "45.10.20.5/32" in kube.api_obj.route["spec"]["routes"][0]["match"]
    client.flush()
    done = [e for _, b in client.sent if _ == "events" for e in b["events"] if e["event_type"] == "REFLEX_EXECUTED"]
    assert done[0]["details"]["approuvé par"] == "Matthieu" and done[0]["details"]["décision"] == proposed
    assert done[0]["event_id"].startswith("exe-")
