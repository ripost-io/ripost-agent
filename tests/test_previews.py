import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from ripost_agent import previews
from ripost_agent.previews import Previews

NOW = datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)
SHA = "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6a7b8c9d0"
IMAGE = "registry.example.com/app/auth:gha-0000000-dev"
HOTFIX = "registry.example.com/app/auth:gha-a1b2c3d-dev"


class NotFound(Exception):
    status = 404


def merge(base, patch):
    for key, value in patch.items():
        if value is None:
            base.pop(key, None)
        elif key == "containers":
            for c in value:
                next(x for x in base[key] if x["name"] == c["name"]).update(c)
        elif isinstance(value, dict):
            merge(base.setdefault(key, {}), value)
        else:
            base[key] = value


class FakeCluster:
    """Deployments, pods, Secrets, ConfigMaps et Services, en mémoire"""

    def __init__(self):
        self.objects = {}
        self.calls = []
        self.healthy = True
        self.restarts = 0
        self.add("deployment", "preprod", {
            "metadata": {"name": "auth", "namespace": "preprod", "generation": 1, "annotations": {}},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "auth"}},
                     "template": {"metadata": {"labels": {"app": "auth"}}, "spec": {
                         "serviceAccountName": "auth",
                         "containers": [{"name": "web", "image": IMAGE,
                                         "envFrom": [{"secretRef": {"name": "auth-env"}}],
                                         "env": [{"name": "X", "valueFrom": {"configMapKeyRef": {"name": "auth-conf",
                                                                                                "key": "x"}}}]}]}}},
            "status": {}})
        self.add("secret", "preprod", {"metadata": {"name": "auth-env"}, "data": {"K": "dg=="}, "type": "Opaque"})
        self.add("config_map", "preprod", {"metadata": {"name": "auth-conf"}, "data": {"x": "1"}})
        self.apps = self.core = self.api = self

    def add(self, kind, ns, obj):
        obj["metadata"].setdefault("namespace", ns)
        self.objects[(kind, ns, obj["metadata"]["name"])] = obj

    def get(self, kind, ns, name):
        if (kind, ns, name) not in self.objects:
            raise NotFound()
        obj = self.objects[(kind, ns, name)]
        if kind == "deployment":
            # Le cluster « déploie » : prêt si l'image est saine
            obj["status"] = ({"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "availableReplicas": 1}
                             if self.healthy else {"replicas": 1, "updatedReplicas": 1})
        return deepcopy(obj)

    def sanitize_for_serialization(self, value):
        return value

    # apps
    def read_namespaced_deployment(self, name, ns):
        return self.get("deployment", ns, name)

    def patch_namespaced_deployment(self, name, ns, body):
        self.calls.append(("patch", ns, name))
        merge(self.objects[("deployment", ns, name)], deepcopy(body))

    def create_namespaced_deployment(self, ns, body):
        self.calls.append(("create", ns, body["metadata"]["name"]))
        self.add("deployment", ns, deepcopy(body))

    def delete_namespaced_deployment(self, name, ns):
        self.objects.pop(("deployment", ns, name))

    # core
    def list_namespaced_pod(self, ns, label_selector):
        items = []
        for (kind, n, _), d in self.objects.items():
            labels = d["spec"]["template"]["metadata"]["labels"] if kind == "deployment" else {}
            if kind == "deployment" and n == ns and all(f"{k}={v}" in label_selector.split(",")
                                                        for k, v in labels.items()):
                image = d["spec"]["template"]["spec"]["containers"][0]["image"]
                items.append({"status": {"containerStatuses": [{
                    "image": image, "restartCount": self.restarts,
                    "state": {} if self.healthy else {"waiting": {"reason": "ImagePullBackOff"}}}]}})
        return {"items": items}

    def create_namespaced_service(self, ns, body):
        self.add("service", ns, deepcopy(body))

    def delete_namespaced_service(self, name, ns):
        self.objects.pop(("service", ns, name), None)


for _kind in ("secret", "config_map"):
    def _make(kind):
        setattr(FakeCluster, f"read_namespaced_{kind}", lambda self, name, ns: self.get(kind, ns, name))
        setattr(FakeCluster, f"create_namespaced_{kind}", lambda self, ns, body: self.add(kind, ns, deepcopy(body)))
        setattr(FakeCluster, f"replace_namespaced_{kind}",
                lambda self, name, ns, body: self.add(kind, ns, deepcopy(body)))
        setattr(FakeCluster, f"delete_namespaced_{kind}", lambda self, name, ns: self.objects.pop((kind, ns, name)))
        setattr(FakeCluster, f"patch_namespaced_{kind}",
                lambda self, name, ns, body: merge(self.objects[(kind, ns, name)], deepcopy(body)))
        setattr(FakeCluster, f"list_namespaced_{kind}", lambda self, ns, label_selector: {"items": [
            deepcopy(o) for (k, n, _), o in self.objects.items() if k == kind and n == ns
            and (o["metadata"].get("labels") or {}).get("app.kubernetes.io/managed-by") == "ripost-agent"]})
    _make(_kind)


def settings(**extra):
    return {"enabled": True, "mode": "replace", "modes": ["replace", "isolated"], "namespace": "ripost-correctifs",
            "ttlMinutes": 60, "waitMinutes": 20, "observeMinutes": 5,
            "targets": [{"service": "authentification", "namespace": "preprod", "deployment": "auth",
                         "imageTag": "gha-{sha7}-dev", "secrets": ["auth-env"], "configMaps": ["auth-conf"]}],
            **extra}


def image_of(cluster, ns="preprod", name="auth"):
    return cluster.objects[("deployment", ns, name)]["spec"]["template"]["spec"]["containers"][0]["image"]


def state_of(cluster, ns="preprod", name="auth"):
    raw = (cluster.objects[("deployment", ns, name)]["metadata"].get("annotations") or {}).get(previews.STATE)
    return json.loads(raw) if raw else None


def kinds(events):
    return [e["event_type"] for e in events]


def test_etiquette_seule_changee():
    assert previews.image_with_tag(IMAGE, "gha-a1b2c3d-dev") == HOTFIX
    assert previews.image_with_tag("localhost:5000/app@sha256:abc", "x") == "localhost:5000/app:x"
    assert previews.image_with_tag("nginx", "1.2") == "nginx:1.2"


def test_remplacement_temporaire_puis_image_remise():
    cluster = FakeCluster()
    p = Previews(cluster, settings())
    events = p.order({"id": "hf-715", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    assert kinds(events) == ["PREVIEW_STARTED"] and image_of(cluster) == HOTFIX
    assert state_of(cluster)["original"] == IMAGE
    assert kinds(p.tick(NOW + timedelta(minutes=1))) == ["PREVIEW_DEPLOYED"]
    assert p.tick(NOW + timedelta(minutes=3)) == []                      # observation en cours
    ready = p.tick(NOW + timedelta(minutes=7))
    assert kinds(ready) == ["PREVIEW_READY"] and state_of(cluster)["phase"] == "ready"
    ended = p.order({"id": "hf-715", "service": "authentification", "action": "stop"}, NOW + timedelta(minutes=8))
    assert kinds(ended) == ["PREVIEW_ENDED"] and image_of(cluster) == IMAGE and state_of(cluster) is None


def test_service_qui_ne_demarre_pas_image_remise_aussitot():
    cluster = FakeCluster()
    cluster.healthy = False
    p = Previews(cluster, settings())
    p.order({"id": "hf-1", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    assert p.tick(NOW + timedelta(minutes=5)) == []                      # l'image peut être en construction
    failed = p.tick(NOW + timedelta(minutes=21))
    assert kinds(failed) == ["PREVIEW_FAILED"] and "ImagePullBackOff" in failed[0]["details"]["résultat"]
    assert image_of(cluster) == IMAGE


def test_redemarrage_pendant_l_observation():
    cluster = FakeCluster()
    p = Previews(cluster, settings())
    p.order({"id": "hf-2", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    p.tick(NOW + timedelta(minutes=1))
    cluster.restarts = 2
    assert kinds(p.tick(NOW + timedelta(minutes=2))) == ["PREVIEW_FAILED"] and image_of(cluster) == IMAGE


def test_ci_qui_redeploie_pendant_l_essai_n_est_pas_ecrasee():
    cluster = FakeCluster()
    p = Previews(cluster, settings())
    p.order({"id": "hf-3", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    cluster.objects[("deployment", "preprod", "auth")]["spec"]["template"]["spec"]["containers"][0]["image"] = \
        "registry.example.com/app/auth:gha-9999999-dev"
    assert kinds(p.tick(NOW + timedelta(minutes=1))) == ["PREVIEW_INTERRUPTED"]
    assert image_of(cluster) == "registry.example.com/app/auth:gha-9999999-dev" and state_of(cluster) is None


def test_echeance_sans_nouvel_ordre():
    cluster = FakeCluster()
    p = Previews(cluster, settings(ttlMinutes=30))
    p.order({"id": "hf-4", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    ended = p.tick(NOW + timedelta(minutes=31))
    assert kinds(ended) == ["PREVIEW_ENDED"] and "échéance" in ended[0]["details"]["résultat"]
    assert image_of(cluster) == IMAGE


def test_espace_separe_copie_et_nettoyage():
    cluster = FakeCluster()
    p = Previews(cluster, settings(targets=[{**settings()["targets"][0], "http": {"port": 8000}}]))
    events = p.order({"id": "hf-5", "service": "authentification", "sha": SHA, "action": "start",
                      "mode": "isolated"}, NOW)
    assert kinds(events) == ["PREVIEW_STARTED"], events
    assert image_of(cluster) == IMAGE                                    # la préprod n'est pas touchée
    copy = cluster.objects[("deployment", "ripost-correctifs", "auth-ripost")]
    pod = copy["spec"]["template"]["spec"]
    assert pod["containers"][0]["image"] == HOTFIX and copy["spec"]["replicas"] == 1
    assert copy["spec"]["template"]["metadata"]["labels"].get("app") is None   # hors des Services de la préprod
    assert "preprod.svc.cluster.local" in pod["dnsConfig"]["searches"]
    assert pod["serviceAccountName"] == "default" and pod["automountServiceAccountToken"] is False
    assert ("secret", "ripost-correctifs", "auth-env") in cluster.objects
    assert ("config_map", "ripost-correctifs", "auth-conf") in cluster.objects
    assert ("service", "ripost-correctifs", "auth-ripost") in cluster.objects
    p.order({"id": "hf-5", "service": "authentification", "action": "stop"}, NOW + timedelta(minutes=1))
    assert not any(ns == "ripost-correctifs" for (_, ns, _) in cluster.objects)


@pytest.mark.parametrize("change,expected", [
    ({"targets": [{**settings()["targets"][0], "secrets": []}]}, "secrets non déclarés pour la copie : auth-env"),
    ({"targets": [{**settings()["targets"][0], "role": "worker"}]}, "worker"),
    ({"modes": ["replace"]}, "non permis"),
])
def test_espace_separe_refus(change, expected):
    cluster = FakeCluster()
    p = Previews(cluster, settings(**change))
    events = p.order({"id": "hf-6", "service": "authentification", "sha": SHA, "action": "start",
                      "mode": "isolated"}, NOW)
    assert kinds(events) == ["PREVIEW_FAILED"] and expected in events[0]["details"]["résultat"]
    assert not any(k == "deployment" and ns == "ripost-correctifs" for (k, ns, _) in cluster.objects)


@pytest.mark.parametrize("order,expected", [
    ({"service": "inconnu", "sha": SHA, "action": "start"}, "non ouvert"),
    ({"service": "authentification", "sha": "pas-un-commit", "action": "start"}, "commit invalide"),
    ({"service": "authentification", "sha": SHA, "action": "start", "check": "//evil"}, "contrôle invalide"),
    ({"service": "authentification", "sha": SHA, "action": "deploy-prod"}, "ordre inconnu"),
])
def test_ordres_refuses(order, expected):
    cluster = FakeCluster()
    events = Previews(cluster, settings()).order({"id": "hf-7", **order}, NOW)
    assert kinds(events) == ["PREVIEW_FAILED"] and expected in events[0]["details"]["résultat"]
    assert image_of(cluster) == IMAGE


def test_desactive_par_defaut_et_un_seul_essai_par_service():
    cluster = FakeCluster()
    assert kinds(Previews(cluster, {}).order({"id": "x", "service": "authentification", "sha": SHA,
                                              "action": "start"}, NOW)) == ["PREVIEW_FAILED"]
    p = Previews(cluster, settings())
    p.order({"id": "hf-8", "service": "authentification", "sha": SHA, "action": "start"}, NOW)
    p.order({"id": "hf-9", "service": "authentification", "sha": "b" * 40, "action": "start"}, NOW)
    assert state_of(cluster)["id"] == "hf-9" and state_of(cluster)["original"] == IMAGE
    assert p.describe() == [{"service": "authentification", "namespace": "preprod", "deployment": "auth",
                             "role": "web", "mode": "replace", "modes": ["replace", "isolated"], "checks": False}]
