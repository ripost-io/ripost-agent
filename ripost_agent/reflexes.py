"""
Réflexes : règles locales évaluées chaque minute sur les événements de
sécurité que l'agent a reçus (applications) ou produits (ingress).

Modes :
- `observation` : l'agent dit à Ripost ce qu'il aurait fait (REFLEX_OBSERVED) ;
- `validation` : il le propose (REFLEX_PROPOSED) ; Ripost ne peut qu'approuver
  une proposition faite ici, l'agent l'exécute ensuite (actions.py) ;
- `auto` : il l'exécute lui-même, dans les plafonds (REFLEX_EXECUTED ou
  REFLEX_FAILED ; au-delà du plafond, REFLEX_CAPPED, rien n'est fait).
Une règle `validation` ou `auto` dont l'action n'est pas activée dans le
chart retombe en `observation` (avertissement dans le signal de vie).

Règle (valeur `reflexes` du chart, JSON) :
    {"name": "bannir-leurre", "action": "ban_ip" | "app:<nom>", "mode": "observation",
     "triggers": [{"event_types": [...], "window_minutes": 15, "threshold": 1,
                   "details_match": {"risk_level": ["critical"]},
                   "sum": "count",                 # additionne details.count au lieu de compter
                   "distinct": "user_id",          # compte des valeurs distinctes
                   "group_by": "ip" | "details.<champ>" | "none",
                   "reason": "visite du leurre"}],
     "duration_hours": 24, "max_per_hour": 20,
     "exclude_ips": [...], "exclude_cidrs": [...], "exclude_shared_proxies": true}

Une règle `ban_ip` groupe toujours par adresse IP et n'en retient que les
publiques. Une décision (règle, cible) n'est rapportée qu'une fois par
`duration_hours` (24 h par défaut).

Réflexes d'état, évalués sur les relevés de l'état du cluster (5 min) :
    {"name": "memoire", "action": "raise_memory", "on": ["OOMKilled"],
     "factor": 1.5, "max_memory": "4Gi", "kinds": ["Deployment"]}
    {"name": "redemarrer", "action": "restart", "on": ["CrashLoopBackOff", "Restarts"],
     "min_restarts": 3, "kinds": ["Deployment"]}
    {"name": "relancer", "action": "rerun_cronjob", "on": ["CronJobFailed"],
     "exclude_workloads": ["ma-tache"]}
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import threading
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

log = logging.getLogger("ripost-agent")

KEEP = timedelta(hours=24)
MAX_EVENTS = 50000
MODES = ("observation", "validation", "auto")
EVENT_FOR_MODE = {"observation": "REFLEX_OBSERVED", "validation": "REFLEX_PROPOSED", "auto": "REFLEX_AUTO"}
STATE_ACTIONS = ("raise_memory", "restart", "rerun_cronjob")
MI = 1024 ** 2
# Sorties partagées par beaucoup d'utilisateurs : les bannir bloquerait des
# clients légitimes. Cloudflare WARP / iCloud Private Relay et les plages de
# proxy Cloudflare (https://www.cloudflare.com/ips-v4/ et ips-v6/).
SHARED_PROXIES = tuple(ipaddress.ip_network(p) for p in (
    "104.28.0.0/16",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
))


def _ip(value) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def public_ip(value) -> bool:
    a = _ip(value)
    return bool(a) and not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                            or a.is_reserved or a.is_unspecified)


def _in(value, networks) -> bool:
    a = _ip(value)
    return bool(a) and any(a.version == n.version and a in n for n in networks)


def _time(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _field(event: Dict[str, Any], path: str):
    if path.startswith("details."):
        return (event.get("details") or {}).get(path[8:])
    return event.get(path)


def _matches(event: Dict[str, Any], wanted: Dict[str, Any]) -> bool:
    details = event.get("details") or {}
    return all(details.get(k) in (v if isinstance(v, list) else [v]) for k, v in (wanted or {}).items())


class RuleError(ValueError):
    pass


def _with_modes(raw, enabled):
    for r in raw:
        if isinstance(r, dict) and (r.get("mode") or "observation") not in ("observation",) \
                and (r.get("mode") in MODES) and not enabled(str(r.get("action"))):
            r = {**r, "mode": "observation",
                 "downgraded": f"mode {r['mode']} demandé, action {r.get('action')} non activée dans le chart"}
        yield r


def new_memory_limit(current: Optional[str], factor: float, ceiling: Optional[str]) -> Optional[str]:
    """×factor arrondi au multiple de 64 Mi supérieur, plafonné ; None si inconnue ou déjà au plafond"""
    from .state import parse_quantity
    now_b, cap_b = parse_quantity(current), parse_quantity(ceiling or "4Gi")
    if not now_b or not cap_b or now_b >= cap_b:
        return None
    new_mi = min(cap_b / MI, math.ceil(now_b / MI * factor / 64) * 64)
    return f"{int(new_mi)}Mi"


def compile_rules(raw: List[Dict[str, Any]], enabled=lambda action: False) -> List[Dict[str, Any]]:
    """Règles compilées ; `enabled(action)` dit si le chart a activé l'action"""
    rules = []
    for r in _with_modes(raw or [], enabled):
        mode = (r.get("mode") if isinstance(r, dict) else None) or "observation"
        if isinstance(r, dict) and r.get("action") in STATE_ACTIONS:
            if not r.get("name") or not r.get("on"):
                raise RuleError(f"réflexe d'état incomplet (name, on) : {r!r}")
            if mode not in MODES:
                raise RuleError(f"réflexe {r['name']} : mode {mode!r} inconnu ({', '.join(MODES)})")
            rules.append({**r, "mode": mode, "state": True, "on": set(r["on"]), "triggers": [],
                          "duration": timedelta(hours=int(r.get("duration_hours") or 24)),
                          "max_per_hour": int(r.get("max_per_hour") or 0)})
            continue
        if not isinstance(r, dict) or not r.get("name") or not r.get("action") or not r.get("triggers"):
            raise RuleError(f"réflexe incomplet (name, action, triggers) : {r!r}")
        if mode not in MODES:
            raise RuleError(f"réflexe {r['name']} : mode {mode!r} inconnu ({', '.join(MODES)})")
        action = str(r["action"])
        if action != "ban_ip" and not action.startswith("app:"):
            raise RuleError(f"réflexe {r['name']} : action {action!r} inconnue "
                            f"(ban_ip, app:<nom>, {', '.join(STATE_ACTIONS)})")
        triggers = []
        for t in r["triggers"]:
            types = {str(x).upper() for x in t.get("event_types") or []}
            if not types:
                raise RuleError(f"réflexe {r['name']} : déclencheur sans event_types")
            triggers.append({**t, "event_types": types, "window": timedelta(minutes=int(t.get("window_minutes") or 15)),
                             "threshold": int(t.get("threshold") or 1),
                             "group_by": "ip" if action == "ban_ip" else (t.get("group_by") or "none")})
        rules.append({**r, "mode": mode, "action": action, "triggers": triggers,
                      "duration": timedelta(hours=int(r.get("duration_hours") or 24)),
                      "max_per_hour": int(r.get("max_per_hour") or 0),
                      "exclude_ips": set(r.get("exclude_ips") or []),
                      "exclude_cidrs": tuple(ipaddress.ip_network(c, strict=False) for c in r.get("exclude_cidrs") or [])})
    return rules


class Reflexes:
    def __init__(self, rules: List[Dict[str, Any]], cluster: str):
        self.rules = rules
        self.cluster = cluster
        self.events: Deque[Dict[str, Any]] = deque(maxlen=MAX_EVENTS)
        self.lock = threading.Lock()
        self.decided: Dict[Tuple[str, str], datetime] = {}
        self.recent: Dict[str, Deque[datetime]] = defaultdict(deque)
        self.stats = {"observed": 0, "capped": 0}

    def summary(self) -> List[Dict[str, Any]]:
        return [{"name": r["name"], "action": r["action"], "mode": r["mode"],
                 **({"on": sorted(r["on"])} if r.get("state") else {}),
                 **({"downgraded": r["downgraded"]} if r.get("downgraded") else {}),
                 "triggers": [{"event_types": sorted(t["event_types"]), "threshold": t["threshold"],
                               "window_minutes": int(t["window"].total_seconds() // 60)} for t in r["triggers"]]}
                for r in self.rules]

    def observe_state(self, observations: List[Dict[str, Any]], now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Réflexes d'état sur un relevé de l'état du cluster"""
        now = now or datetime.now(timezone.utc)
        out = []
        for rule in (r for r in self.rules if r.get("state")):
            for o in observations:
                found = self._state_target(rule, o)
                if found:
                    out += self._decide(rule, *found, now)
        return out

    def _state_target(self, rule, o):
        if o.get("reason") not in rule["on"] or o.get("workload") in set(rule.get("exclude_workloads") or []):
            return None
        kinds = rule.get("kinds") or (["CronJob"] if rule["action"] == "rerun_cronjob" else ["Deployment"])
        if o.get("kind") not in kinds:
            return None
        details = o.get("details") or {}
        target = f"{o.get('namespace')}/{o.get('kind')}/{o.get('workload')}" + (
            f"/{o['container']}" if o.get("container") else "")
        data = {"raison du constat": o.get("reason"), "constat": (o.get("message") or "")[:200]}
        if rule["action"] == "raise_memory":
            after = new_memory_limit(details.get("memory_limit"), float(rule.get("factor") or 1.5),
                                     rule.get("max_memory"))
            if not after:
                return None
            data.update({"limite actuelle": details.get("memory_limit"), "nouvelle limite": after})
            return target, f"mémoire {details.get('memory_limit')} → {after}", data
        if rule["action"] == "restart":
            if int(details.get("restart_count") or 0) < int(rule.get("min_restarts") or 3):
                return None
            data["redémarrages"] = details.get("restart_count")
            return target, f"{details.get('restart_count')} redémarrages ({o.get('reason')})", data
        data["tâche en échec"] = details.get("job")
        return target, f"dernier passage en échec ({details.get('job')})", data

    def add(self, event: Dict[str, Any]) -> None:
        if not self.rules or not event.get("event_type"):
            return
        with self.lock:
            self.events.append({**event, "_at": _time(event.get("timestamp"))})

    def _excluded(self, rule, ip) -> bool:
        return (ip in rule["exclude_ips"] or _in(ip, rule["exclude_cidrs"])
                or (rule.get("exclude_shared_proxies", True) and _in(ip, SHARED_PROXIES)))

    def evaluate(self, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Décisions nouvelles, au format des événements envoyés à Ripost"""
        now = now or datetime.now(timezone.utc)
        with self.lock:
            while self.events and self.events[0]["_at"] < now - KEEP:
                self.events.popleft()
            events = list(self.events)
        for key in [k for k, at in self.decided.items() if at < now - KEEP * 7]:
            del self.decided[key]
        out = []
        for rule in self.rules:
            if rule.get("state"):
                continue
            for target, reason, data in self._targets(rule, events, now):
                out += self._decide(rule, target, reason, data, now)
        return out

    def _decide(self, rule, target, reason, data, now) -> List[Dict[str, Any]]:
        key = (rule["name"], target)
        if key in self.decided and self.decided[key] > now - rule["duration"]:
            return []
        self.decided[key] = now
        done = self.recent[rule["name"]]
        while done and done[0] < now - timedelta(hours=1):
            done.popleft()
        capped = bool(rule["max_per_hour"]) and len(done) >= rule["max_per_hour"]
        if not capped:
            done.append(now)
        self.stats["capped" if capped else "observed"] += 1
        return [self._event(rule, target, reason, data, capped, now)]

    def _targets(self, rule, events, now):
        found: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for t in rule["triggers"]:
            groups: Dict[str, list] = defaultdict(list)
            for e in events:
                if e["event_type"] not in t["event_types"] or e["_at"] < now - t["window"]:
                    continue
                if not _matches(e, t.get("details_match")):
                    continue
                group = "-" if t["group_by"] == "none" else _field(e, t["group_by"])
                if group in (None, ""):
                    continue
                if rule["action"] == "ban_ip" and (not public_ip(group) or self._excluded(rule, group)):
                    continue
                groups[str(group)].append(e)
            for group, items in groups.items():
                if t.get("sum"):
                    value = sum(int(_field(i, f"details.{t['sum']}") or 0) for i in items)
                elif t.get("distinct"):
                    value = len({_field(i, t["distinct"]) for i in items} - {None})
                else:
                    value = len(items)
                if value < t["threshold"] or group in found:
                    continue
                data = {"valeur": value, "seuil": t["threshold"],
                        "fenêtre (min)": int(t["window"].total_seconds() // 60),
                        "types": sorted({i["event_type"] for i in items})}
                if t.get("distinct"):
                    data[t["distinct"]] = sorted({str(_field(i, t["distinct"])) for i in items} - {"None"})[:50]
                found[group] = (t.get("reason") or "seuil atteint", data)
        return [(group, reason, data) for group, (reason, data) in sorted(found.items())]

    def _event(self, rule, target, reason, data, capped, now) -> Dict[str, Any]:
        day = now.strftime("%Y-%m-%d")
        # Le mode compte : passer une règle d'observation à validation ne doit pas
        # reprendre l'identifiant d'une décision observée (Ripost la croirait déjà reçue)
        event_id = "rfx-" + hashlib.sha256(
            f"{self.cluster}|{rule['name']}|{rule['mode']}|{target}|{day}".encode()).hexdigest()[:32]
        event_type = "REFLEX_CAPPED" if capped and rule["mode"] != "observation" else EVENT_FOR_MODE[rule["mode"]]
        event = {"type": "security", "event_id": event_id, "timestamp": now.isoformat(),
                 "microservice": "ripost-agent", "event_type": event_type, "outcome": "success",
                 "details": {"réflexe": rule["name"], "action": rule["action"], "mode": rule["mode"],
                             "cible": target, "raison": reason, "plafonné": capped,
                             "durée (h)": int(rule["duration"].total_seconds() // 3600), **data,
                             "cluster": self.cluster, "source": "agent"}}
        if rule["action"] == "ban_ip":
            event["ip"] = target
        return event
