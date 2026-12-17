"""
Exécution des réflexes (modes `auto` et `validation`).

Chaque action n'est possible que si le chart l'a activée (`actions.*`) : il
crée alors le rôle Kubernetes correspondant, et rien de plus. Sans rôle,
l'appel est refusé par Kubernetes et l'échec est rapporté.

- ban_ip : adresse ajoutée à l'IngressRoute de blocage de l'agent (traefik,
  priorité maximale, refus 403), avec son échéance dans une annotation ;
  l'agent retire les adresses échues à chaque passage ;
- restart : redémarrage progressif d'un Deployment (annotation restartedAt) ;
- raise_memory : nouvelle limite mémoire d'un conteneur d'un Deployment ;
- rerun_cronjob : Job créé depuis le CronJob ;
- app:<nom> : appel HTTP interne déclaré (`actions.app`), avec l'en-tête lu
  dans un Secret désigné (jamais envoyé à Ripost) :
      {"name": "deactivate-users", "url": "http://auth.app.svc/api/internal/…",
       "secret": {"namespace": "app", "name": "ripost-agent-auth", "key": "key", "header": "Authorization"},
       "params": {"user_ids": "user_id", "reason": "raison"},   # champ envoyé <- donnée de la décision
       "body": {"dry_run": false}}                              # valeurs fixes
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

log = logging.getLogger("ripost-agent")

BANS_ANNOTATION = "ripost.io/bans"
# Adresse de documentation : une IngressRoute vide doit garder une règle valide
NEVER = "192.0.2.255/32"
TRAEFIK = ("traefik.io", "v1alpha1", "ingressroutes")


class ActionError(Exception):
    pass


def ban_match(cidrs: List[str]) -> str:
    return " || ".join(f"ClientIP(`{c}`)" for c in (sorted(cidrs) or [NEVER]))


class Executor:
    def __init__(self, kube, settings: Dict[str, Any]):
        self.kube = kube
        self.settings = settings or {}

    def enabled(self, action: str) -> bool:
        if action.startswith("app:"):
            return any(a.get("name") == action[4:] for a in self.settings.get("app") or [])
        return bool((self.settings.get(action) or {}).get("enabled"))

    def run(self, action: str, target: str, data: Dict[str, Any], now: datetime) -> str:
        """Exécute ; rend un compte rendu court, lève ActionError"""
        if not self.enabled(action):
            raise ActionError(f"action {action} non activée dans le chart")
        if action == "ban_ip":
            return self.ban_ip(target, int(data.get("durée (h)") or 24), now)
        if action.startswith("app:"):
            return self.app(action[4:], data)
        namespace, kind, name = (target.split("/") + [None, None])[:3]
        container = target.split("/")[3] if target.count("/") >= 3 else None
        if action == "restart":
            return self.restart(namespace, name, now)
        if action == "raise_memory":
            return self.raise_memory(namespace, name, container, data.get("nouvelle limite"))
        if action == "rerun_cronjob":
            return self.rerun_cronjob(namespace, name, now)
        raise ActionError(f"action {action} inconnue")

    # -- traefik
    def _route(self) -> Dict[str, Any]:
        s = self.settings["ban_ip"]
        return self.kube.custom.get_namespaced_custom_object(*TRAEFIK[:2], s["namespace"], TRAEFIK[2], s["ingressRoute"])

    def _save_bans(self, route: Dict[str, Any], bans: Dict[str, str]) -> None:
        s = self.settings["ban_ip"]
        route["metadata"].setdefault("annotations", {})[BANS_ANNOTATION] = json.dumps(bans, sort_keys=True)
        route["spec"]["routes"][0]["match"] = ban_match(list(bans))
        self.kube.custom.replace_namespaced_custom_object(*TRAEFIK[:2], s["namespace"], TRAEFIK[2],
                                                          s["ingressRoute"], route)

    def _bans(self, route) -> Dict[str, str]:
        try:
            return json.loads((route["metadata"].get("annotations") or {}).get(BANS_ANNOTATION) or "{}")
        except ValueError:
            return {}

    def ban_ip(self, ip: str, hours: int, now: datetime) -> str:
        route = self._route()
        bans = self._bans(route)
        cidr = f"{ip}/128" if ":" in ip else f"{ip}/32"
        bans[cidr] = (now + timedelta(hours=hours)).isoformat()
        self._save_bans(route, bans)
        return f"{ip} refusée à l'entrée jusqu'au {bans[cidr][:16]} UTC"

    def expire_bans(self, now: datetime) -> List[str]:
        if not self.enabled("ban_ip"):
            return []
        route = self._route()
        bans = self._bans(route)
        kept = {c: until for c, until in bans.items() if datetime.fromisoformat(until) > now}
        if len(kept) == len(bans):
            return []
        self._save_bans(route, kept)
        return sorted(set(bans) - set(kept))

    # -- déploiements et tâches
    def restart(self, namespace: str, name: str, now: datetime) -> str:
        patch = {"spec": {"template": {"metadata": {"annotations": {
            "kubectl.kubernetes.io/restartedAt": now.isoformat(), "ripost.io/restarted-by": "ripost-agent"}}}}}
        self.kube.apps.patch_namespaced_deployment(name, namespace, patch)
        return f"redémarrage progressif de {namespace}/{name} lancé"

    def raise_memory(self, namespace: str, name: str, container: Optional[str], limit: Optional[str]) -> str:
        if not container or not limit:
            raise ActionError("conteneur ou nouvelle limite inconnus")
        deployment = self.kube.apps.read_namespaced_deployment(name, namespace)
        names = [c.name for c in deployment.spec.template.spec.containers]
        if container not in names:
            raise ActionError(f"conteneur {container} absent de {namespace}/{name}")
        patch = {"spec": {"template": {"spec": {"containers": [
            {"name": container, "resources": {"limits": {"memory": limit}}}]}}}}
        self.kube.apps.patch_namespaced_deployment(name, namespace, patch)
        return f"limite mémoire de {namespace}/{name}/{container} portée à {limit}"

    def rerun_cronjob(self, namespace: str, name: str, now: datetime) -> str:
        cron = self.kube.batch.read_namespaced_cron_job(name, namespace)
        job_name = f"{name[:40]}-ripost-{now.strftime('%m%d%H%M')}"
        body = {"apiVersion": "batch/v1", "kind": "Job",
                "metadata": {"name": job_name, "namespace": namespace,
                             "annotations": {"cronjob.kubernetes.io/instantiate": "ripost-agent"},
                             "ownerReferences": [{"apiVersion": "batch/v1", "kind": "CronJob", "name": name,
                                                  "uid": cron.metadata.uid, "controller": False}]},
                "spec": self.kube.api.sanitize_for_serialization(cron.spec.job_template.spec)}
        self.kube.batch.create_namespaced_job(namespace, body)
        return f"tâche {namespace}/{name} relancée ({job_name})"

    # -- actions de l'application
    def app(self, name: str, data: Dict[str, Any]) -> str:
        spec = next(a for a in self.settings.get("app") or [] if a.get("name") == name)
        headers = {"Content-Type": "application/json"}
        secret = spec.get("secret") or {}
        if secret:
            value = self.kube.secret_value(secret["namespace"], secret["name"], secret["key"])
            headers[secret.get("header") or "Authorization"] = value
        body = dict(spec.get("body") or {})
        body.update({field: data[source] for field, source in (spec.get("params") or {}).items() if source in data})
        request = urllib.request.Request(spec["url"], data=json.dumps(body).encode(),
                                         method=spec.get("method") or "POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return f"{name} : HTTP {response.status}"
        except urllib.error.HTTPError as e:
            raise ActionError(f"{name} : HTTP {e.code}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ActionError(f"{name} : injoignable ({type(e).__name__})") from e
