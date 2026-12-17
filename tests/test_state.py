from datetime import datetime, timedelta, timezone

from ripost_agent import state

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def pod(name, rs="web-7d9f8c6b5", ns="app", **status):
    return {"metadata": {"name": name, "namespace": ns, "creationTimestamp": "2026-12-17T11:00:00Z",
                         "ownerReferences": [{"kind": "ReplicaSet", "name": rs}]},
            "spec": {"containers": [{"name": "web", "resources": {"limits": {"memory": "512Mi"}}}]},
            "status": {"phase": "Running", **status}}


def oom(restarts):
    return [{"name": "web", "restartCount": restarts,
             "lastState": {"terminated": {"reason": "OOMKilled", "finishedAt": "2026-12-17T11:50:00Z"}}}]


def test_un_constat_par_deploiement_et_non_par_pod():
    found = state.observe_pods([pod("web-7d9f8c6b5-aaaaa", containerStatuses=oom(2)),
                                pod("web-7d9f8c6b5-bbbbb", containerStatuses=oom(4))], NOW)
    assert len(found) == 1
    o = found[0]
    assert (o["kind"], o["workload"], o["container"], o["reason"]) == ("Deployment", "web", "web", "OOMKilled")
    assert o["details"]["pods"] == 2


def test_pending_explique_par_l_image_non_double():
    waiting = [{"name": "web", "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]
    found = state.observe_pods([pod("web-7d9f8c6b5-aaaaa", phase="Pending", containerStatuses=waiting)], NOW)
    assert [o["reason"] for o in found] == ["ImagePullBackOff"]


def test_tache_planifiee_en_echec():
    cron = {"metadata": {"name": "rapport", "namespace": "app"}, "spec": {"schedule": "0 * * * *"}}
    jobs = [{"metadata": {"name": f"rapport-2995{i}", "namespace": "app", "creationTimestamp": f"2026-12-17T0{i}:00:00Z",
                          "ownerReferences": [{"kind": "CronJob", "name": "rapport"}]},
             "status": {"failed": 1 if i == 2 else 0, "succeeded": 0 if i == 2 else 1}} for i in (1, 2)]
    found = state.observe_cronjobs([cron], jobs)
    assert [(o["workload"], o["occurrence"]) for o in found] == [("rapport", "rapport-29952")]
    # Le passage suivant réussit : plus rien
    jobs[1]["status"] = {"succeeded": 1}
    assert state.observe_cronjobs([cron], jobs) == []


def test_posture_registres_et_certificats():
    dep = {"metadata": {"name": "web", "namespace": "app"}, "spec": {"replicas": 2, "template": {"spec": {
        "containers": [{"name": "web", "image": "docker.io/nginx:1", "resources": {"limits": {"memory": "1Gi"}},
                        "livenessProbe": {"httpGet": {"path": "/", "port": 80}}}]}}}}
    cert = {"metadata": {"name": "tls", "namespace": "app"},
            "status": {"conditions": [{"type": "Ready", "status": "True"}],
                       "notAfter": (NOW + timedelta(days=3)).isoformat()}}
    found = state.observe_posture([dep], [cert], NOW, registries=["registry.exemple.fr/"])
    assert {(o["reason"], o["severity"]) for o in found} == {("UnexpectedRegistry", "critical"),
                                                            ("CertificateExpiring", "critical")}
    # Sans registres déclarés, pas de contrôle d'origine des images
    assert [o["reason"] for o in state.observe_posture([dep], [], NOW)] == []


def test_memoire_proche_de_la_limite():
    p = pod("web-7d9f8c6b5-aaaaa")
    metrics = [{"metadata": {"name": "web-7d9f8c6b5-aaaaa", "namespace": "app"},
                "containers": [{"name": "web", "usage": {"memory": "500Mi"}}]}]
    found = state.observe_memory([p], metrics)
    assert [(o["reason"], o["severity"], o["workload"]) for o in found] == [("HighMemory", "critical", "web")]


def test_annotation_d_absence_de_sonde_reglable():
    dep = {"metadata": {"name": "collecteur", "namespace": "app", "annotations": {"exemple.fr/no-probe": "en sommeil"}},
           "spec": {"replicas": 1, "template": {"spec": {"containers": [
               {"name": "c", "image": "i", "resources": {"limits": {"memory": "1Gi"}}}]}}}}
    assert [o["reason"] for o in state.observe_posture([dep], [], NOW)] == ["NoLivenessProbe"]
    assert state.observe_posture([dep], [], NOW, no_probe_annotations=["exemple.fr/no-probe"]) == []
