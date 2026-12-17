from datetime import datetime, timedelta, timezone

import pytest

from ripost_agent import reflexes
from ripost_agent.config import Config
from ripost_agent.main import Agent

from test_agent import FakeClient, FakeKube

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
HONEYPOT = ["HONEYPOT_HIT", "HONEYPOT_REGISTRATION", "HONEYPOT_CANARY", "HONEYPOT_OPERATOR_VIEW", "HONEYPOT_DNS"]
LEGAL = [
    {"name": "bannir-leurre-et-scanners", "action": "ban_ip", "max_per_hour": 2, "exclude_ips": ["62.4.5.7"],
     "triggers": [
         {"event_types": HONEYPOT, "window_minutes": 15, "threshold": 1, "reason": "visite du leurre"},
         {"event_types": ["SCANNER_PROBE"], "window_minutes": 1440, "threshold": 150, "sum": "count",
          "reason": "scanner lent"}]},
    {"name": "fermer-inscriptions", "action": "app:close-signups", "duration_hours": 4, "triggers": [
        {"event_types": ["SIGNUP_CREATED"], "details_match": {"risk_level": ["critical"]}, "window_minutes": 60,
         "threshold": 3, "reason": "inscriptions à risque critique"},
        {"event_types": ["SMS_PUMPING_SUSPECTED"], "window_minutes": 15, "threshold": 1, "reason": "pompage de SMS"}]},
    {"name": "desactiver-campagne", "action": "app:deactivate-users", "triggers": [
        {"event_types": ["SIGNUP_CREATED"], "details_match": {"risk_level": ["critical"]}, "window_minutes": 1440,
         "group_by": "details.fingerprint", "distinct": "user_id", "threshold": 3, "reason": "campagne"}]},
]


def ev(event_type, at=NOW, **kw):
    return {"event_type": event_type, "timestamp": (at - timedelta(minutes=1)).isoformat(), **kw}


def engine():
    return reflexes.Reflexes(reflexes.compile_rules(LEGAL), "legal-prod")


def by_rule(decisions):
    out = {}
    for d in decisions:
        out.setdefault(d["details"]["réflexe"], []).append(d["details"]["cible"])
    return out


def test_bannissements_leurre_scanner_exclusions_et_plafond():
    r = engine()
    r.add(ev("HONEYPOT_CANARY", ip="45.10.20.5"))
    r.add(ev("HONEYPOT_HIT", ip="10.0.0.3"))              # adresse privée
    r.add(ev("HONEYPOT_HIT", ip="104.28.1.1"))            # Private Relay
    r.add(ev("HONEYPOT_HIT", ip="62.4.5.7"))          # liste d'exclusion
    r.add(ev("HONEYPOT_HIT", ip="45.10.20.9", at=NOW - timedelta(minutes=30)))   # hors fenêtre
    for i in range(3):
        r.add(ev("SCANNER_PROBE", ip="81.2.3.1", at=NOW - timedelta(hours=i * 5), details={"count": 60}))
    r.add(ev("SCANNER_PROBE", ip="81.2.3.2", details={"count": 149}))
    r.add(ev("SCANNER_PROBE", ip="81.2.3.3", details={"count": 200}))
    decisions = r.evaluate(NOW)
    targets = {d["details"]["cible"]: d for d in decisions}
    assert sorted(targets) == ["45.10.20.5", "81.2.3.1", "81.2.3.3"]
    assert targets["45.10.20.5"]["details"]["raison"] == "visite du leurre"
    assert targets["81.2.3.1"]["details"]["valeur"] == 180 and targets["81.2.3.1"]["ip"] == "81.2.3.1"
    # Plafond de 2 par heure : la troisième est rapportée comme plafonnée
    assert [d["details"]["plafonné"] for d in decisions].count(True) == 1
    # Déjà décidé : rien de nouveau dans les 24 h
    assert r.evaluate(NOW + timedelta(minutes=5)) == []
    assert all(d["event_type"] == "REFLEX_OBSERVED" and d["event_id"].startswith("rfx-") for d in decisions)


def test_inscriptions_et_campagne():
    r = engine()
    for uid, fp in [(1, "A"), (2, "A"), (3, "A"), (4, "B")]:
        r.add(ev("SIGNUP_CREATED", user_id=uid, details={"risk_level": "critical", "fingerprint": fp}))
    r.add(ev("SIGNUP_CREATED", user_id=5, details={"risk_level": "low", "fingerprint": "A"}))
    got = by_rule(r.evaluate(NOW))
    assert got == {"fermer-inscriptions": ["-"], "desactiver-campagne": ["A"]}
    r2 = engine()
    r2.add(ev("SMS_PUMPING_SUSPECTED"))
    assert by_rule(r2.evaluate(NOW)) == {"fermer-inscriptions": ["-"]}


def test_mode_sans_action_activee_retombe_en_observation():
    rules = reflexes.compile_rules([{**LEGAL[0], "mode": "auto"}])
    assert rules[0]["mode"] == "observation" and "non activée" in rules[0]["downgraded"]
    assert reflexes.compile_rules([{**LEGAL[0], "mode": "auto"}], lambda a: a == "ban_ip")[0]["mode"] == "auto"
    with pytest.raises(reflexes.RuleError):
        reflexes.compile_rules([{**LEGAL[0], "mode": "tout-de-suite"}])
    with pytest.raises(reflexes.RuleError):
        reflexes.compile_rules([{**LEGAL[0], "action": "delete_namespace"}])


def test_agent_configuration_fautive_ne_l_arrete_pas(tmp_path):
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path), reflexes=[{"name": "x"}]), kube=FakeKube(),
                  client=FakeClient(str(tmp_path)))
    assert agent.reflexes_error and agent.reflexes.rules == []
    agent.heartbeat()
    assert agent.client.sent[-1][1]["settings"]["reflexes_error"]


def test_agent_evenements_recus_alimentent_les_reflexes(tmp_path):
    client = FakeClient(str(tmp_path))
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path), cluster="legal-prod", reflexes=LEGAL),
                  kube=FakeKube(), client=client)
    now = datetime.now(timezone.utc)
    agent.receive("security", {"event_id": "h1", "event_type": "HONEYPOT_CANARY", "ip": "45.10.20.5",
                               "timestamp": now.isoformat()})
    agent.run_reflexes()
    client.flush()
    sent = client.sent[-1][1]["events"]
    assert [e["event_type"] for e in sent] == ["HONEYPOT_CANARY", "REFLEX_OBSERVED"]
    assert agent.health["reflexes"]["observed"] == 1


STATE = [
    {"name": "memoire", "action": "raise_memory", "on": ["OOMKilled"], "factor": 1.5, "max_memory": "4Gi"},
    {"name": "redemarrer", "action": "restart", "on": ["CrashLoopBackOff", "Restarts"], "min_restarts": 3},
    {"name": "relancer", "action": "rerun_cronjob", "on": ["CronJobFailed"],
     "exclude_workloads": ["ivakeel-monitoring-remediation"]},
]


def obs(reason, kind="Deployment", workload="web", container="web", **details):
    return {"namespace": "app", "kind": kind, "workload": workload, "container": container, "reason": reason,
            "message": "m", "details": details}


def test_memoire_arrondie_et_plafonnee():
    assert reflexes.new_memory_limit("2Gi", 1.5, "4Gi") == "3072Mi"
    assert reflexes.new_memory_limit("1000Mi", 1.5, "4Gi") == "1536Mi"
    assert reflexes.new_memory_limit("3Gi", 1.5, "4Gi") == "4096Mi"
    assert reflexes.new_memory_limit("4Gi", 1.5, "4Gi") is None
    assert reflexes.new_memory_limit(None, 1.5, "4Gi") is None


def test_reflexes_d_etat():
    r = reflexes.Reflexes(reflexes.compile_rules(STATE), "legal-prod")
    observations = [
        obs("OOMKilled", memory_limit="2Gi"),
        obs("OOMKilled", kind="StatefulSet", workload="db", memory_limit="1Gi"),   # pas un Deployment
        obs("Restarts", workload="api", restart_count=5),
        obs("CrashLoopBackOff", workload="worker", restart_count=2),               # sous le seuil
        obs("CronJobFailed", kind="CronJob", workload="sync", container=None, job="sync-123"),
        obs("CronJobFailed", kind="CronJob", workload="ivakeel-monitoring-remediation", container=None, job="x"),
        obs("NoLivenessProbe"),
    ]
    decisions = r.observe_state(observations, NOW)
    got = {d["details"]["réflexe"]: (d["details"]["cible"], d["details"]["raison"]) for d in decisions}
    assert got == {"memoire": ("app/Deployment/web/web", "mémoire 2Gi → 3072Mi"),
                   "redemarrer": ("app/Deployment/api/web", "5 redémarrages (Restarts)"),
                   "relancer": ("app/CronJob/sync", "dernier passage en échec (sync-123)")}
    # Même relevé 5 min plus tard : rien de nouveau
    assert r.observe_state(observations, NOW + timedelta(minutes=5)) == []
    # Les réflexes d'état ne sont pas évalués sur les événements
    assert r.evaluate(NOW) == []


def test_identifiant_different_selon_le_mode():
    observed = reflexes.Reflexes(reflexes.compile_rules([STATE[2]]), "c")
    proposed = reflexes.Reflexes(reflexes.compile_rules([{**STATE[2], "mode": "validation"}], lambda a: True), "c")
    o = obs("CronJobFailed", kind="CronJob", workload="sync", container=None, job="sync-1")
    a, b = observed.observe_state([o], NOW), proposed.observe_state([o], NOW)
    assert a[0]["event_type"] == "REFLEX_OBSERVED" and b[0]["event_type"] == "REFLEX_PROPOSED"
    assert a[0]["event_id"] != b[0]["event_id"]
