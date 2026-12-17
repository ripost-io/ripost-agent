"""
État du cluster : ce qui ne tourne pas, ou mal.

Chaque passage relève l'ensemble des écarts en cours ; Ripost ouvre ce qui
apparaît et ferme ce qui a disparu. Un écart est identifié par l'objet qui le
porte (déploiement, tâche planifiée, conteneur), pas par le pod : les pods
changent de nom à chaque déploiement.

- conteneurs : dernier arrêt OOMKilled, attente CrashLoopBackOff /
  CreateContainerConfigError / ImagePullBackOff…, redémarrages répétés ;
- pods en attente depuis plus de 5 min ;
- déploiements sans réplique disponible ;
- tâches planifiées dont le dernier passage a échoué ;
- conteneurs à plus de 85 % de leur limite mémoire (metrics-server) ;
- posture : conteneur sans limites ou sans sonde de vie, image hors des
  registres attendus, certificat (cert-manager) non prêt ou proche de
  l'expiration.

Les fonctions `observe_*` sont pures : elles prennent les objets bruts de
l'API Kubernetes et rendent des observations.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

WAITING_REASONS = {
    "CrashLoopBackOff": "critical",
    "CreateContainerConfigError": "critical",
    "ImagePullBackOff": "critical",
    "ErrImagePull": "critical",
    "CreateContainerError": "critical",
    "InvalidImageName": "critical",
}
MEMORY_RATIO_WARNING = 0.85
PENDING_AFTER_MINUTES = 5
CERT_EXPIRY_WARNING_DAYS = 15
# Annotation d'un déploiement dont l'absence de sonde de vie est assumée
# (d'autres se règlent : RIPOST_NO_PROBE_ANNOTATIONS)
NO_PROBE_ANNOTATION = "ripost.io/no-probe"

Observation = Dict[str, Any]


def parse_quantity(value: Optional[str]) -> Optional[int]:
    """Quantité Kubernetes → octets (mémoire) ou unités brutes."""
    if value is None:
        return None
    m = re.fullmatch(r"([0-9.]+)([a-zA-Z]*)", str(value))
    if not m:
        return None
    number, unit = float(m.group(1)), m.group(2)
    factors = {"": 1, "n": 1e-9, "u": 1e-6, "m": 1e-3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
               "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4}
    if unit not in factors:
        return None
    return int(number * factors[unit])


def _time(value: Optional[str]) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def owner(pod: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """(kind, name) de l'objet propriétaire : Deployment via ReplicaSet, CronJob via Job."""
    for ref in pod.get("metadata", {}).get("ownerReferences", []) or []:
        kind, name = ref.get("kind"), ref.get("name") or ""
        if kind == "ReplicaSet":
            return "Deployment", re.sub(r"-[a-z0-9]{5,10}$", "", name)
        if kind == "Job":
            return "CronJob", re.sub(r"-\d{6,}$", "", name)
        if kind in ("StatefulSet", "DaemonSet", "Deployment", "CronJob"):
            return kind, name
    return None, None


def _obs(namespace, kind, workload, container, reason, severity, message, details=None,
         occurrence=None) -> Observation:
    return {"namespace": namespace, "kind": kind, "workload": workload, "container": container,
            "reason": reason, "severity": severity, "message": (message or "")[:1000],
            "details": details or {}, "occurrence": None if occurrence is None else str(occurrence)}


def observe_pods(pods: Iterable[Dict[str, Any]], now: datetime) -> List[Observation]:
    found: List[Observation] = []
    for pod in pods:
        meta, status, spec = pod.get("metadata", {}), pod.get("status", {}), pod.get("spec", {})
        ns, name = meta.get("namespace"), meta.get("name")
        owner_kind, workload = owner(pod)
        # Pod sans propriétaire : il est lui-même l'objet suivi
        kind, target = (owner_kind, workload) if workload else ("Pod", name)

        # Un conteneur en attente d'image ou de configuration garde le pod en
        # « Pending » : la cause est relevée plus bas, inutile de la doubler.
        explained = any(((cs.get("state") or {}).get("waiting") or {}).get("reason") in WAITING_REASONS
                        for cs in status.get("containerStatuses", []) or [])
        if status.get("phase") == "Pending" and not explained:
            created = _time(meta.get("creationTimestamp")) or now
            if now - created > timedelta(minutes=PENDING_AFTER_MINUTES):
                found.append(_obs(ns, kind, target, None, "Pending", "warning",
                                  f"Pod en attente depuis {int((now - created).total_seconds() // 60)} min",
                                  {"pod": name, "conditions": [
                                      {k: c.get(k) for k in ("type", "status", "reason", "message")}
                                      for c in status.get("conditions", [])[:3]]}))

        limits = {c.get("name"): (c.get("resources", {}).get("limits", {}) or {}).get("memory")
                  for c in spec.get("containers", []) or []}
        for cs in status.get("containerStatuses", []) or []:
            cname = cs.get("name")
            restarts = cs.get("restartCount", 0) or 0
            last = (cs.get("lastState") or {}).get("terminated") or {}
            waiting = (cs.get("state") or {}).get("waiting") or {}

            if last.get("reason") == "OOMKilled":
                found.append(_obs(ns, kind, target, cname, "OOMKilled", "critical",
                                  f"Conteneur arrêté pour dépassement mémoire (limite {limits.get(cname) or '?'}), "
                                  f"{restarts} redémarrage(s)",
                                  {"pod": name, "restart_count": restarts, "memory_limit": limits.get(cname),
                                   "finished_at": last.get("finishedAt"), "exit_code": last.get("exitCode")},
                                  occurrence=f"{restarts}:{last.get('finishedAt')}"))

            reason = waiting.get("reason")
            if reason in WAITING_REASONS:
                found.append(_obs(ns, kind, target, cname, reason, WAITING_REASONS[reason],
                                  waiting.get("message") or reason,
                                  {"pod": name, "restart_count": restarts, "image": cs.get("image")}))

            if restarts >= 3 and last.get("reason") not in (None, "OOMKilled", "Completed"):
                found.append(_obs(ns, kind, target, cname, "Restarts", "warning",
                                  f"{restarts} redémarrage(s), dernier arrêt : {last.get('reason')} "
                                  f"(code {last.get('exitCode')})",
                                  {"pod": name, "restart_count": restarts, "last_reason": last.get("reason"),
                                   "exit_code": last.get("exitCode"), "finished_at": last.get("finishedAt")},
                                  occurrence=restarts))
    return _dedupe(found)


def observe_memory(pods: Iterable[Dict[str, Any]], metrics: Iterable[Dict[str, Any]]) -> List[Observation]:
    limits: Dict[tuple, Dict[str, Any]] = {}
    for pod in pods:
        meta, spec = pod.get("metadata", {}), pod.get("spec", {})
        owner_kind, workload = owner(pod)
        for c in spec.get("containers", []) or []:
            limit = parse_quantity((c.get("resources", {}).get("limits", {}) or {}).get("memory"))
            if limit:
                limits[(meta.get("namespace"), meta.get("name"), c.get("name"))] = {
                    "limit": limit, "kind": owner_kind or "Pod", "workload": workload or meta.get("name")}
    found = []
    for m in metrics:
        meta = m.get("metadata", {})
        for c in m.get("containers", []) or []:
            key = (meta.get("namespace"), meta.get("name"), c.get("name"))
            if key not in limits:
                continue
            usage = parse_quantity((c.get("usage") or {}).get("memory"))
            if usage is None:
                continue
            ref = limits[key]
            ratio = usage / ref["limit"]
            if ratio >= MEMORY_RATIO_WARNING:
                found.append(_obs(key[0], ref["kind"], ref["workload"], key[2], "HighMemory",
                                  "warning" if ratio < 0.95 else "critical",
                                  f"Mémoire à {ratio:.0%} de la limite "
                                  f"({usage // 1024**2} Mi / {ref['limit'] // 1024**2} Mi)",
                                  {"pod": key[1], "usage_bytes": usage, "limit_bytes": ref["limit"],
                                   "ratio": round(ratio, 3)}))
    return _dedupe(found)


def observe_deployments(deployments: Iterable[Dict[str, Any]]) -> List[Observation]:
    found = []
    for d in deployments:
        meta, spec, status = d.get("metadata", {}), d.get("spec", {}), d.get("status", {})
        desired = spec.get("replicas", 1) or 0
        available = status.get("availableReplicas", 0) or 0
        if desired > 0 and available == 0:
            found.append(_obs(meta.get("namespace"), "Deployment", meta.get("name"), None, "Unavailable", "critical",
                              f"Aucune réplique disponible ({available}/{desired})",
                              {"desired": desired, "available": available,
                               "conditions": [{k: c.get(k) for k in ("type", "status", "reason")}
                                              for c in status.get("conditions", []) or []]}))
    return found


def observe_cronjobs(cronjobs: Iterable[Dict[str, Any]], jobs: Iterable[Dict[str, Any]]) -> List[Observation]:
    """Dernier passage de chaque tâche planifiée en échec."""
    latest: Dict[tuple, Dict[str, Any]] = {}
    for j in jobs:
        meta = j.get("metadata", {})
        cron = next((r.get("name") for r in meta.get("ownerReferences", []) or [] if r.get("kind") == "CronJob"), None)
        if not cron:
            continue
        key = (meta.get("namespace"), cron)
        created = meta.get("creationTimestamp") or ""
        if key not in latest or created > latest[key]["created"]:
            latest[key] = {"created": created, "job": j}
    found = []
    for cj in cronjobs:
        meta = cj.get("metadata", {})
        if cj.get("spec", {}).get("suspend"):
            continue
        last = latest.get((meta.get("namespace"), meta.get("name")))
        if not last:
            continue
        st = last["job"].get("status", {})
        if (st.get("failed") or 0) and not (st.get("succeeded") or 0) and not (st.get("active") or 0):
            cond = next((c for c in st.get("conditions", []) or [] if c.get("type") == "Failed"), {})
            job_name = last["job"].get("metadata", {}).get("name")
            found.append(_obs(meta.get("namespace"), "CronJob", meta.get("name"), None, "CronJobFailed", "warning",
                              f"Dernier passage en échec : {cond.get('reason') or 'Failed'} — "
                              f"{(cond.get('message') or '')[:300]}",
                              {"job": job_name, "started_at": st.get("startTime"),
                               "schedule": cj.get("spec", {}).get("schedule")},
                              occurrence=job_name))
    return found


def observe_posture(deployments: Iterable[Dict[str, Any]], certificates: Iterable[Dict[str, Any]],
                    now: datetime, registries: Iterable[str] = (),
                    no_probe_annotations: Iterable[str] = ()) -> List[Observation]:
    """Écarts durables : une observation par écart, fermée quand il disparaît."""
    registries = tuple(registries)
    no_probe = {NO_PROBE_ANNOTATION, *no_probe_annotations}
    found = []
    for d in deployments:
        meta, spec = d.get("metadata", {}), d.get("spec", {})
        name, ns = meta.get("name"), meta.get("namespace")
        if (spec.get("replicas", 1) or 0) == 0:
            continue
        annotations = meta.get("annotations") or {}
        for c in spec.get("template", {}).get("spec", {}).get("containers", []) or []:
            cname, image = c.get("name"), c.get("image") or ""
            if not (c.get("resources") or {}).get("limits"):
                found.append(_obs(ns, "Deployment", name, cname, "NoResourceLimits", "warning",
                                  "Conteneur sans limites de ressources : un emballement touche les voisins du nœud",
                                  {"image": image[:200]}))
            if not c.get("livenessProbe") and not no_probe.intersection(annotations):
                found.append(_obs(ns, "Deployment", name, cname, "NoLivenessProbe", "warning",
                                  "Pas de sonde de vie : un conteneur figé reste considéré comme prêt "
                                  f"(annotation {NO_PROBE_ANNOTATION}=<raison> si c'est voulu)",
                                  {"image": image[:200]}))
            if registries and image and not image.startswith(registries):
                found.append(_obs(ns, "Deployment", name, cname, "UnexpectedRegistry", "critical",
                                  f"Image hors des registres attendus : {image[:120]}",
                                  {"image": image[:200], "registries": list(registries)}))
    for cert in certificates:
        meta, status = cert.get("metadata", {}), cert.get("status", {})
        ready = next((c.get("status") for c in status.get("conditions", []) or [] if c.get("type") == "Ready"), None)
        expire = _time(status.get("notAfter"))
        if ready == "False":
            found.append(_obs(meta.get("namespace"), "Certificate", meta.get("name"), None, "CertificateNotReady",
                              "critical", "Certificat TLS non prêt (renouvellement en échec ?)",
                              {"not_after": status.get("notAfter"),
                               "dns_names": cert.get("spec", {}).get("dnsNames", [])[:5]}))
        elif expire and expire - now < timedelta(days=CERT_EXPIRY_WARNING_DAYS):
            found.append(_obs(meta.get("namespace"), "Certificate", meta.get("name"), None, "CertificateExpiring",
                              "critical" if expire - now < timedelta(days=5) else "warning",
                              f"Certificat TLS expire le {expire.date()} ({(expire - now).days} j)",
                              {"not_after": status.get("notAfter"),
                               "dns_names": cert.get("spec", {}).get("dnsNames", [])[:5]}))
    return found


def _dedupe(found: List[Observation]) -> List[Observation]:
    """Plusieurs pods d'un même objet : une seule observation, la plus grave
    (puis la première), avec le nombre de pods touchés."""
    rank = {"critical": 2, "warning": 1}
    out: Dict[tuple, Observation] = {}
    for o in found:
        key = (o["namespace"], o["kind"], o["workload"], o["container"], o["reason"])
        if key not in out:
            out[key] = dict(o, details=dict(o["details"], pods=1))
            continue
        kept = out[key]
        pods = kept["details"]["pods"] + 1
        if rank.get(o["severity"], 0) > rank.get(kept["severity"], 0):
            out[key] = dict(o, details=dict(o["details"], pods=pods))
        else:
            kept["details"]["pods"] = pods
    return list(out.values())


def collect(data: Dict[str, Any], now: datetime, registries: Iterable[str] = (),
            no_probe_annotations: Iterable[str] = ()) -> List[Observation]:
    pods = data.get("pods", [])
    return (observe_pods(pods, now)
            + observe_memory(pods, data.get("metrics", []))
            + observe_deployments(data.get("deployments", []))
            + observe_cronjobs(data.get("cronjobs", []), data.get("jobs", []))
            + observe_posture(data.get("deployments", []), data.get("certificates", []), now, registries,
                              no_probe_annotations))
