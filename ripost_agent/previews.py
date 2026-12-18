"""
Préproduction des correctifs (`previews`) : l'image d'un correctif, construite
par la CI du client depuis une branche ripost/hotfix-*, essayée en préprod
avant d'être proposée pour la production.

Ripost n'envoie qu'un ordre réduit : {id, service, sha, action: start|stop,
check?}. Tout le reste vient du chart, donc du client : services ouverts,
Deployment de préprod, gabarit d'étiquette de l'image, mode, durée. L'image
essayée est l'image actuelle du Deployment dont seule l'étiquette change :
jamais une image d'un autre dépôt. L'agent ne touche jamais la production.

Deux modes, par défaut pour tous les services et réglables service par service :
- replace : l'étiquette du Deployment de préprod est remplacée le temps de
  l'essai, l'image d'origine notée dans une annotation (ripost.io/preview) ;
  elle est remise à l'arrêt, à l'échéance, ou tout de suite si le service ne
  démarre pas. Si la CI redéploie entre-temps, l'essai est « interrompu » et
  rien n'est écrasé ;
- isolated : une copie du Deployment (1 pod, étiquettes propres, que les
  Services de la préprod ne sélectionnent pas) dans l'espace des correctifs.
  Dans un autre espace que la préprod, les Secrets et ConfigMaps déclarés
  sont copiés et l'espace de la préprod est ajouté à la recherche DNS : les
  noms courts des autres services restent valables. Refusés : les workers
  (ils videraient les files de la préprod) et les volumes persistants.

Déroulé : starting (déploiement, l'image peut encore être en construction) →
observing (aucun redémarrage, URL de contrôle en GET) → ready, puis fin.
Chaque étape devient un événement PREVIEW_* (details.preview = id de l'ordre).
L'état vit dans les annotations Kubernetes : un redémarrage de l'agent ne
perd aucun essai, et l'échéance est tenue même sans nouvel ordre.
"""
from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger("ripost-agent")

STATE = "ripost.io/preview"
OF = "ripost.io/preview-of"
COPY = "ripost.io/preview-copy"
MANAGED = {"app.kubernetes.io/managed-by": "ripost-agent"}
SHA = re.compile(r"^[0-9a-f]{7,40}$")
ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CHECK_TIMEOUT = 10


class PreviewError(Exception):
    pass


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def image_with_tag(image: str, tag: str) -> str:
    """Même dépôt d'image, autre étiquette (un condensé @sha256 est retiré)"""
    base = image.split("@", 1)[0]
    slash = base.rfind("/")
    colon = base.rfind(":")
    if colon > slash:
        base = base[:colon]
    return f"{base}:{tag}"


def tag_for(template: str, sha: str) -> str:
    return template.replace("{sha7}", sha[:7]).replace("{sha}", sha)


def _refs(pod_spec: Dict[str, Any]) -> Dict[str, set]:
    """Secrets et ConfigMaps dont dépend un gabarit de pod"""
    refs = {"secrets": set(), "configMaps": set()}
    for volume in pod_spec.get("volumes") or []:
        if volume.get("secret"):
            refs["secrets"].add(volume["secret"].get("secretName"))
        if volume.get("configMap"):
            refs["configMaps"].add(volume["configMap"].get("name"))
        for source in (volume.get("projected") or {}).get("sources") or []:
            if source.get("secret"):
                refs["secrets"].add(source["secret"].get("name"))
            if source.get("configMap"):
                refs["configMaps"].add(source["configMap"].get("name"))
    for container in (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or []):
        for source in container.get("envFrom") or []:
            if source.get("secretRef"):
                refs["secrets"].add(source["secretRef"].get("name"))
            if source.get("configMapRef"):
                refs["configMaps"].add(source["configMapRef"].get("name"))
        for env in container.get("env") or []:
            value_from = env.get("valueFrom") or {}
            if value_from.get("secretKeyRef"):
                refs["secrets"].add(value_from["secretKeyRef"].get("name"))
            if value_from.get("configMapKeyRef"):
                refs["configMaps"].add(value_from["configMapKeyRef"].get("name"))
    for pull in pod_spec.get("imagePullSecrets") or []:
        refs["secrets"].add(pull.get("name"))
    return {k: {n for n in v if n} for k, v in refs.items()}


class Previews:
    def __init__(self, kube, settings: Dict[str, Any]):
        self.kube = kube
        self.settings = settings or {}

    @property
    def enabled(self) -> bool:
        return bool(self.settings.get("enabled"))

    def target(self, service: str) -> Dict[str, Any]:
        for t in self.settings.get("targets") or []:
            if t.get("service") == service:
                return t
        raise PreviewError(f"service « {service} » non ouvert aux correctifs dans le chart")

    def mode(self, target: Dict[str, Any], asked: Optional[str] = None) -> str:
        """Mode du chart, ou celui choisi dans Ripost s'il fait partie des modes permis"""
        default = target.get("mode") or self.settings.get("mode") or "replace"
        allowed = target.get("modes") or self.settings.get("modes") or [default]
        mode = asked or default
        if mode not in ("replace", "isolated"):
            raise PreviewError(f"mode inconnu : {mode}")
        if mode not in allowed:
            raise PreviewError(f"mode {mode} non permis par le chart pour ce service ({', '.join(allowed)})")
        return mode

    def describe(self) -> List[Dict[str, Any]]:
        """Réglages montrés à Ripost (heartbeat) : jamais de Secret"""
        out = []
        for t in self.settings.get("targets") or []:
            default = t.get("mode") or self.settings.get("mode") or "replace"
            out.append({"service": t.get("service"), "namespace": t.get("namespace"),
                        "deployment": t.get("deployment"), "role": t.get("role") or "web",
                        "mode": default, "modes": t.get("modes") or self.settings.get("modes") or [default],
                        "checks": bool((t.get("http") or {}).get("port"))})
        return out

    def _minutes(self, key: str, default: int) -> timedelta:
        return timedelta(minutes=int(self.settings.get(key) or default))

    # -- lecture / écriture Kubernetes (dictionnaires)
    def _read(self, namespace: str, name: str) -> Optional[Dict[str, Any]]:
        try:
            return self.kube.api.sanitize_for_serialization(self.kube.apps.read_namespaced_deployment(name, namespace))
        except Exception as e:  # noqa: BLE001
            if getattr(e, "status", None) == 404:
                return None
            raise

    def _container(self, deployment: Dict[str, Any], target: Dict[str, Any]) -> Dict[str, Any]:
        containers = deployment["spec"]["template"]["spec"]["containers"]
        wanted = target.get("container")
        found = next((c for c in containers if c["name"] == wanted), None) if wanted else containers[0]
        if found is None:
            raise PreviewError(f"conteneur {wanted} absent de {target['deployment']}")
        return found

    def _set_state(self, namespace: str, name: str, state: Optional[Dict[str, Any]]) -> None:
        value = json.dumps(state, sort_keys=True) if state else None
        self.kube.apps.patch_namespaced_deployment(name, namespace, {"metadata": {"annotations": {STATE: value}}})

    @staticmethod
    def _state(deployment: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        raw = ((deployment or {}).get("metadata", {}).get("annotations") or {}).get(STATE)
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            return None

    def _where(self, target: Dict[str, Any], mode: str) -> tuple:
        """(espace, nom) du Deployment qui porte l'essai"""
        if mode == "replace":
            return target["namespace"], target["deployment"]
        return self.settings.get("namespace") or target["namespace"], f"{target['deployment'][:50]}-ripost"

    def _allowed(self, target: Dict[str, Any]) -> List[str]:
        default = target.get("mode") or self.settings.get("mode") or "replace"
        return list(target.get("modes") or self.settings.get("modes") or [default])

    def _current(self, target: Dict[str, Any]) -> Optional[tuple]:
        """Essai en cours du service : (espace, nom, Deployment, état), où qu'il soit"""
        for mode in ("replace", "isolated"):
            if mode not in self._allowed(target):
                continue                       # pas de rôle là-bas : on ne lit pas
            namespace, name = self._where(target, mode)
            deployment = self._read(namespace, name)
            state = self._state(deployment)
            if state and state.get("mode") == mode:
                return namespace, name, deployment, state
        return None

    # -- ordres
    def order(self, order: Dict[str, Any], now: datetime) -> List[Dict[str, Any]]:
        """Ordre reçu de Ripost ; rend les événements à envoyer"""
        preview_id = str(order.get("id") or "")
        if not ID.match(preview_id):
            return []
        try:
            if not self.enabled:
                raise PreviewError("préproduction des correctifs non activée dans le chart")
            target = self.target(str(order.get("service") or ""))
            if order.get("action") == "stop":
                return self.stop(target, preview_id, "arrêté à la demande", now)
            if order.get("action") != "start":
                raise PreviewError(f"ordre inconnu : {order.get('action')}")
            return [self.start(target, preview_id, str(order.get("sha") or "").lower(), order.get("check"),
                               order.get("mode"), now)]
        except PreviewError as e:
            return [self._event(preview_id, order.get("service"), "PREVIEW_FAILED", now, résultat=str(e))]
        except Exception as e:  # noqa: BLE001 — rapporté, jamais retenté seul
            return [self._event(preview_id, order.get("service"), "PREVIEW_FAILED", now,
                                résultat=f"{type(e).__name__}: {e}"[:300])]

    def start(self, target: Dict[str, Any], preview_id: str, sha: str, check: Any, asked: Optional[str],
              now: datetime) -> Dict[str, Any]:
        if not SHA.match(sha):
            raise PreviewError("commit invalide")
        if check is not None and not (isinstance(check, str) and check.startswith("/")
                                      and not check.startswith("//") and len(check) <= 300):
            raise PreviewError("URL de contrôle invalide (chemin commençant par /)")
        mode = self.mode(target, asked)
        current = self._current(target)
        if current and current[3].get("id") == preview_id:
            raise PreviewError("essai déjà en cours")
        if current:
            # Un seul essai par service : le précédent s'arrête
            self._end(target, *current)
        source = self._read(target["namespace"], target["deployment"])
        if source is None:
            raise PreviewError(f"{target['namespace']}/{target['deployment']} introuvable")
        namespace, name = self._where(target, mode)
        container = self._container(source, target)
        original = container["image"]
        image = image_with_tag(original, tag_for(target.get("imageTag") or "{sha}", sha))
        state = {"id": preview_id, "service": target["service"], "sha": sha, "image": image, "original": original,
                 "mode": mode, "phase": "starting", "check": check, "started": _iso(now),
                 "wait_until": _iso(now + self._minutes("waitMinutes", 20)),
                 "expires": _iso(now + self._minutes("ttlMinutes", 60))}
        if mode == "replace":
            self.kube.apps.patch_namespaced_deployment(target["deployment"], target["namespace"], {
                "metadata": {"annotations": {STATE: json.dumps(state, sort_keys=True)}},
                "spec": {"template": {"spec": {"containers": [{"name": container["name"], "image": image}]}}}})
        else:
            self._create_copy(target, source, container["name"], image, state)
        log.info("préprod du correctif %s : %s (%s)", preview_id, image, mode)
        return self._event(preview_id, target["service"], "PREVIEW_STARTED", now, image=image, mode=mode,
                           espace=namespace, résultat=f"{namespace}/{name} : {image}")

    def stop(self, target: Dict[str, Any], preview_id: str, reason: str, now: datetime) -> List[Dict[str, Any]]:
        current = self._current(target)
        if not current or current[3].get("id") != preview_id:
            return []
        result = self._end(target, *current)
        return [self._event(preview_id, target["service"], "PREVIEW_ENDED", now, résultat=f"{reason} ; {result}")]

    def _end(self, target: Dict[str, Any], namespace: str, name: str, deployment: Dict[str, Any],
             state: Dict[str, Any]) -> str:
        if state["mode"] == "isolated":
            self._delete_copy(namespace, name)
            return "copie supprimée"
        container = self._container(deployment, target)
        if container["image"] != state["image"]:
            # La CI a redéployé pendant l'essai : on ne réécrit pas son image
            self._set_state(namespace, name, None)
            return f"image déjà remplacée ({container['image']}), rien remis"
        self.kube.apps.patch_namespaced_deployment(name, namespace, {
            "metadata": {"annotations": {STATE: None}},
            "spec": {"template": {"spec": {"containers": [{"name": container["name"], "image": state["original"]}]}}}})
        return f"image d'origine remise ({state['original']})"

    # -- suivi
    def tick(self, now: datetime) -> List[Dict[str, Any]]:
        """Fait avancer les essais en cours ; rend les événements"""
        if not self.enabled:
            return []
        events = []
        for target in self.settings.get("targets") or []:
            try:
                events += self._advance(target, now)
            except Exception as e:  # noqa: BLE001 — un service en échec n'arrête pas les autres
                log.warning("préprod de %s : %s", target.get("service"), e)
        return events

    def _advance(self, target: Dict[str, Any], now: datetime) -> List[Dict[str, Any]]:
        current = self._current(target)
        if not current:
            return []
        namespace, name, deployment, state = current
        service, preview_id = target["service"], state["id"]
        if state["mode"] == "replace" and self._container(deployment, target)["image"] != state["image"]:
            self._set_state(namespace, name, None)
            return [self._event(preview_id, service, "PREVIEW_INTERRUPTED", now,
                                résultat="la préprod a été redéployée pendant l'essai")]
        if now >= datetime.fromisoformat(state["expires"]):
            result = self._end(target, namespace, name, deployment, state)
            return [self._event(preview_id, service, "PREVIEW_ENDED", now, résultat=f"échéance ; {result}")]
        ready, restarts, why = self._health(namespace, deployment, state)
        phase = state["phase"]
        if phase == "starting":
            if ready:
                state.update(phase="observing", observe_until=_iso(now + self._minutes("observeMinutes", 5)),
                             restarts=restarts)
                self._set_state(namespace, name, state)
                return [self._event(preview_id, service, "PREVIEW_DEPLOYED", now, résultat="pods prêts")]
            if now >= datetime.fromisoformat(state["wait_until"]):
                result = self._end(target, namespace, name, deployment, state)
                return [self._event(preview_id, service, "PREVIEW_FAILED", now,
                                    résultat=f"pas prêt à temps ({why}) ; {result}")]
            return []
        if phase == "observing":
            if restarts > int(state.get("restarts") or 0) or not ready:
                result = self._end(target, namespace, name, deployment, state)
                return [self._event(preview_id, service, "PREVIEW_FAILED", now,
                                    résultat=f"instable pendant l'observation ({why or 'redémarrage'}) ; {result}")]
            if now < datetime.fromisoformat(state["observe_until"]):
                return []
            checks = self._checks(target, namespace, name, state)
            failed = [c for c in checks if not c["ok"]]
            if failed:
                result = self._end(target, namespace, name, deployment, state)
                return [self._event(preview_id, service, "PREVIEW_FAILED", now, contrôles=checks,
                                    résultat=f"contrôle en échec ; {result}")]
            state["phase"] = "ready"
            self._set_state(namespace, name, state)
            return [self._event(preview_id, service, "PREVIEW_READY", now, contrôles=checks,
                                résultat=f"stable, {len(checks)} contrôle(s) réussi(s)")]
        return []

    def _health(self, namespace: str, deployment: Dict[str, Any], state: Dict[str, Any]) -> tuple:
        """(prêt, redémarrages des pods de l'essai, raison)"""
        status = deployment.get("status") or {}
        wanted = deployment["spec"].get("replicas") or 1
        ready = (status.get("observedGeneration") or 0) >= (deployment["metadata"].get("generation") or 0) \
            and (status.get("updatedReplicas") or 0) >= wanted and (status.get("availableReplicas") or 0) >= wanted \
            and (status.get("replicas") or 0) == (status.get("updatedReplicas") or 0)
        selector = ",".join(f"{k}={v}" for k, v in (deployment["spec"]["selector"].get("matchLabels") or {}).items())
        pods = self.kube.api.sanitize_for_serialization(
            self.kube.core.list_namespaced_pod(namespace, label_selector=selector)).get("items") or []
        restarts, why = 0, ""
        for pod in pods:
            for cs in (pod.get("status") or {}).get("containerStatuses") or []:
                if cs.get("image") != state["image"] and not str(cs.get("image", "")).endswith(state["image"]):
                    continue
                restarts += cs.get("restartCount") or 0
                waiting = (cs.get("state") or {}).get("waiting") or {}
                if waiting.get("reason"):
                    why = waiting["reason"]          # ImagePullBackOff, CrashLoopBackOff…
        return ready, restarts, why

    def _checks(self, target: Dict[str, Any], namespace: str, name: str, state: Dict[str, Any]) -> List[Dict]:
        http = target.get("http") or {}
        if not http.get("port"):
            return []
        host = (f"{name}.{namespace}.svc" if state["mode"] == "isolated"
                else f"{http.get('service') or target['deployment']}.{namespace}.svc")
        paths = list(http.get("checks") or []) + ([state["check"]] if state.get("check") else [])
        out = []
        for path in paths[:10]:
            url = f"http://{host}:{int(http['port'])}{path}"
            try:
                with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=CHECK_TIMEOUT) as r:
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                out.append({"chemin": path, "ok": False, "résultat": type(e).__name__})
                continue
            out.append({"chemin": path, "ok": code < 500, "résultat": f"HTTP {code}"})
        return out

    # -- espace des correctifs
    def _create_copy(self, target: Dict[str, Any], source: Dict[str, Any], container: str, image: str,
                     state: Dict[str, Any]) -> None:
        if (target.get("role") or "web") != "web" and not target.get("allowIsolatedWorker"):
            raise PreviewError("un worker ne s'essaie pas en espace séparé : il prendrait les tâches de la préprod")
        pod = deepcopy(source["spec"]["template"]["spec"])
        if any(v.get("persistentVolumeClaim") for v in pod.get("volumes") or []):
            raise PreviewError("volume persistant : essai impossible en espace séparé")
        src_ns = target["namespace"]
        namespace, name = self._where(target, "isolated")
        if namespace != src_ns:
            refs = _refs(pod)
            for kind, declared in (("secrets", target.get("secrets") or []), ("configMaps", target.get("configMaps") or [])):
                missing = sorted(refs[kind] - set(declared))
                if missing:
                    raise PreviewError(f"{kind} non déclarés pour la copie : {', '.join(missing)}")
            for secret in sorted(refs["secrets"]):
                self._copy("secret", src_ns, namespace, secret, target["deployment"])
            for config in sorted(refs["configMaps"]):
                self._copy("config_map", src_ns, namespace, config, target["deployment"])
            dns = pod.setdefault("dnsConfig", {})
            dns["searches"] = list(dict.fromkeys((dns.get("searches") or []) + [f"{src_ns}.svc.cluster.local"]))
            # Le compte de service de la préprod n'existe pas ici et ses droits ne suivent pas
            pod["serviceAccountName"] = "default"
            pod["automountServiceAccountToken"] = False
        pod.pop("nodeName", None)
        for c in pod["containers"]:
            if c["name"] == container:
                c["image"] = image
        labels = {OF: target["deployment"][:63], **MANAGED}
        body = {"apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": name, "namespace": namespace, "labels": labels,
                             "annotations": {STATE: json.dumps(state, sort_keys=True)}},
                "spec": {"replicas": 1, "selector": {"matchLabels": {OF: target["deployment"][:63]}},
                         "template": {"metadata": {"labels": labels}, "spec": pod}}}
        self.kube.apps.create_namespaced_deployment(namespace, body)
        port = (target.get("http") or {}).get("port")
        if port:
            self.kube.core.create_namespaced_service(namespace, {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": name, "namespace": namespace, "labels": labels},
                "spec": {"selector": {OF: target["deployment"][:63]},
                         "ports": [{"port": int(port), "targetPort": int(port)}]}})

    def _copy(self, kind: str, src_ns: str, namespace: str, name: str, owner: str) -> None:
        read = getattr(self.kube.core, f"read_namespaced_{kind}")
        obj = self.kube.api.sanitize_for_serialization(read(name, src_ns))
        body = {"apiVersion": "v1", "kind": "Secret" if kind == "secret" else "ConfigMap",
                "metadata": {"name": name, "namespace": namespace, "labels": dict(MANAGED),
                             "annotations": {COPY: owner}},
                **{k: obj[k] for k in ("data", "type", "binaryData") if obj.get(k)}}
        try:
            existing = self.kube.api.sanitize_for_serialization(
                read(name, namespace))
            users = set((existing["metadata"].get("annotations") or {}).get(COPY, "").split(",")) - {""}
            body["metadata"]["annotations"][COPY] = ",".join(sorted(users | {owner}))
            getattr(self.kube.core, f"replace_namespaced_{kind}")(name, namespace, body)
        except Exception as e:  # noqa: BLE001
            if getattr(e, "status", None) != 404:
                raise
            getattr(self.kube.core, f"create_namespaced_{kind}")(namespace, body)

    def _delete_copy(self, namespace: str, name: str) -> None:
        deployment = self._read(namespace, name) or {}
        owner = ((deployment.get("metadata") or {}).get("labels") or {}).get(OF)
        for call in (lambda: self.kube.apps.delete_namespaced_deployment(name, namespace),
                     lambda: self.kube.core.delete_namespaced_service(name, namespace)):
            try:
                call()
            except Exception as e:  # noqa: BLE001
                if getattr(e, "status", None) != 404:
                    raise
        if not owner:
            return
        for kind in ("secret", "config_map"):
            listing = self.kube.api.sanitize_for_serialization(getattr(self.kube.core, f"list_namespaced_{kind}")(
                namespace, label_selector="app.kubernetes.io/managed-by=ripost-agent")).get("items") or []
            for obj in listing:
                meta = obj["metadata"]
                users = set((meta.get("annotations") or {}).get(COPY, "").split(",")) - {""}
                if owner not in users:
                    continue
                if users == {owner}:
                    getattr(self.kube.core, f"delete_namespaced_{kind}")(meta["name"], namespace)
                else:
                    getattr(self.kube.core, f"patch_namespaced_{kind}")(meta["name"], namespace, {
                        "metadata": {"annotations": {COPY: ",".join(sorted(users - {owner}))}}})

    @staticmethod
    def _event(preview_id: str, service: Any, kind: str, now: datetime, **details) -> Dict[str, Any]:
        return {"type": "security", "event_id": f"preview-{preview_id}-{kind.lower()[8:]}-{now.strftime('%H%M%S')}"[:100],
                "timestamp": _iso(now), "microservice": "ripost-agent", "event_type": kind,
                "outcome": "failure" if kind in ("PREVIEW_FAILED", "PREVIEW_INTERRUPTED") else "success",
                "details": {"preview": preview_id, "service": service, **details}}
