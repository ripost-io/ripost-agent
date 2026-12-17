"""Lecture du cluster (compte de service en lecture seule)."""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from . import images

log = logging.getLogger("ripost-agent")


class Kube:
    def __init__(self, watched: Callable[[str], bool]):
        from kubernetes import client, config
        try:
            config.load_incluster_config()
        except Exception:  # noqa: BLE001 — essai hors du cluster
            config.load_kube_config()
        self.client = client
        self.api = client.ApiClient()
        self.core, self.apps, self.batch = client.CoreV1Api(), client.AppsV1Api(), client.BatchV1Api()
        self.custom = client.CustomObjectsApi()
        self.watched = watched

    def _raw(self, items) -> List[Dict[str, Any]]:
        return [self.api.sanitize_for_serialization(i) for i in items]

    def _mine(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [i for i in items if self.watched(i.get("metadata", {}).get("namespace") or "")]

    def version(self) -> Optional[str]:
        try:
            return self.client.VersionApi().get_code().git_version
        except Exception:  # noqa: BLE001
            return None

    def namespaces(self) -> List[str]:
        return sorted(n.metadata.name for n in self.core.list_namespace().items if self.watched(n.metadata.name))

    def state(self) -> Dict[str, Any]:
        data = {
            "pods": self._mine(self._raw(self.core.list_pod_for_all_namespaces().items)),
            "deployments": self._mine(self._raw(self.apps.list_deployment_for_all_namespaces().items)),
            "cronjobs": self._mine(self._raw(self.batch.list_cron_job_for_all_namespaces().items)),
            "jobs": self._mine(self._raw(self.batch.list_job_for_all_namespaces().items)),
            "metrics": [], "certificates": [], "missing": [],
        }
        try:
            data["certificates"] = self._mine(self.custom.list_cluster_custom_object(
                "cert-manager.io", "v1", "certificates").get("items", []))
        except Exception as e:  # noqa: BLE001
            data["missing"].append("cert-manager")
            log.info("certificats illisibles (%s) : contrôle sauté", type(e).__name__)
        try:
            data["metrics"] = self._mine(self.custom.list_cluster_custom_object(
                "metrics.k8s.io", "v1beta1", "pods").get("items", []))
        except Exception as e:  # noqa: BLE001
            data["missing"].append("metrics-server")
            log.info("metrics-server illisible (%s) : mémoire non mesurée", type(e).__name__)
        return data

    def trivy(self) -> Optional[Dict[str, List[Dict[str, Any]]]]:
        """Failles des images ; None si Trivy Operator est absent"""
        try:
            active = {(rs.metadata.namespace, rs.metadata.name)
                      for rs in self.apps.list_replica_set_for_all_namespaces().items
                      if (rs.spec.replicas or 0) > 0}
        except Exception as e:  # noqa: BLE001
            active = None
            log.info("ReplicaSets illisibles (%s) : anciennes révisions non filtrées", type(e).__name__)

        def reports(plural):
            def list_page(**kwargs):
                return self.custom.list_cluster_custom_object("aquasecurity.github.io", "v1alpha1", plural, **kwargs)
            return (r for r in images.pages(list_page) if self.watched(r.get("metadata", {}).get("namespace") or ""))

        try:
            return images.collect(reports("vulnerabilityreports"), reports("exposedsecretreports"), active)
        except Exception as e:  # noqa: BLE001
            log.info("rapports Trivy illisibles (%s) : Trivy Operator absent ?", type(e).__name__)
            return None

    def secret_value(self, namespace: str, name: str, key: str) -> str:
        """Une valeur d'un Secret désigné (droit get limité à ce nom par le chart)"""
        import base64
        data = self.core.read_namespaced_secret(name, namespace).data or {}
        if key not in data:
            raise KeyError(f"clé {key} absente du Secret {namespace}/{name}")
        return base64.b64decode(data[key]).decode()

    # -- journaux (droit pods/log limité aux espaces de noms déclarés)
    def pods(self, namespace: str, selector: str) -> List[str]:
        items = self.core.list_namespaced_pod(namespace, label_selector=selector or None).items
        return [p.metadata.name for p in items if (p.status.phase or "") == "Running"]

    def log(self, namespace: str, pod: str, container: Optional[str], since_seconds: int, limit_bytes: int) -> str:
        kwargs = {"container": container} if container else {}
        return self.core.read_namespaced_pod_log(pod, namespace, since_seconds=since_seconds, timestamps=True,
                                                 limit_bytes=limit_bytes, _preload_content=True, **kwargs)
