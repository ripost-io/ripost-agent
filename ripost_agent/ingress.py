"""
Attaques web lues dans les journaux de l'ingress et des applications.

Chaque minute, l'agent lit les nouvelles lignes des pods déclarés par l'API
Kubernetes (droit pods/log, lecture seule, limité aux espaces de noms
déclarés) et compte par tranche de 10 minutes :
- SCANNER_PROBE : chemins typiques d'un scanner (wp-admin, .env, .git,
  phpmyadmin, phpunit, cgi-bin, actuator…), par adresse et signature ;
- NOT_FOUND_BURST : au moins 60 réponses 404 depuis une même adresse ;
- motifs (logPatterns) : une ligne d'application qui correspond, par pod
  (ex. sondes des Server Actions Next.js).

Format des journaux d'accès : Common/Combined Log Format, celui de traefik
(`--accesslog`) et d'ingress-nginx.

Ne sortent que l'adresse, l'agent utilisateur, les nombres et quelques
chemins sans chaîne de requête. Une tranche n'est envoyée qu'une fois close,
avec un identifiant déterministe : un renvoi ne duplique rien.
"""
from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .scrub import strip_query

log = logging.getLogger("ripost-agent")

# (nom, motif sur le chemin) ; l'ordre décide de l'attribution
SIGNATURES = [
    ("wordpress", re.compile(r"/(wp-admin|wp-login\.php|wp-content|wp-includes|xmlrpc\.php|wlwmanifest\.xml)", re.I)),
    ("dotenv", re.compile(r"/\.env(\.|$|\?)", re.I)),
    ("git", re.compile(r"/\.git(/|$)", re.I)),
    ("phpmyadmin", re.compile(r"/(phpmyadmin|pma|mysql|adminer)", re.I)),
    ("php-rce", re.compile(r"/(vendor/phpunit|eval-stdin\.php|think/app|index\.php\?s=|shell\.php|cmd\.php)", re.I)),
    ("cgi", re.compile(r"/cgi-bin/", re.I)),
    ("config-leak", re.compile(r"/(config\.(json|yml|yaml|php|xml)|\.aws/|\.ssh/|id_rsa|backup\.(zip|sql|tar))", re.I)),
    ("actuator", re.compile(r"/(actuator|manager/html|jmx-console|console/|solr/|druid/)", re.I)),
    ("traversal", re.compile(r"(\.\./|%2e%2e%2f|/etc/passwd)", re.I)),
    ("aws-meta", re.compile(r"/latest/meta-data", re.I)),
]
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
    # suite propre à chaque ingress : traefik « compteur "routeur" », nginx « taille temps [upstream] »
    r'(?: \d+ (?:"(?P<router>[^"]*)"|\S+ \[(?P<upstream>[^\]]*)\]))?')
# Horodatage ajouté par Kubernetes (timestamps=true), nanosecondes comprises
TS_RE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d) (.*)$")
TRANCHE_MINUTES = 10
NOT_FOUND_THRESHOLD = 60
MAX_PATHS = 8
# Lecture bornée par pod et par passage, et jamais plus de 10 minutes en arrière
MAX_BYTES = 16 * 1024 * 1024
MAX_SINCE = 600
# Délai après la fin d'une tranche avant de l'envoyer (lignes en retard)
CLOSE_AFTER = timedelta(seconds=90)


def parse_access(line: str) -> Optional[Dict[str, Any]]:
    m = ACCESS_RE.match(line)
    if not m:
        return None
    d = m.groupdict()
    d["status"] = int(d["status"])
    d["signature"] = next((name for name, rx in SIGNATURES if rx.search(d["path"])), None)
    return d


def split_timestamp(raw: str) -> Tuple[Optional[datetime], str]:
    m = TS_RE.match(raw)
    if not m:
        return None, raw
    base, frac, zone, text = m.groups()
    ts = datetime.fromisoformat(f"{base}.{(frac or '0')[:6].ljust(6, '0')}{'+00:00' if zone == 'Z' else zone}")
    return ts, text


def tranche_of(ts: datetime) -> datetime:
    return ts.replace(minute=ts.minute - ts.minute % TRANCHE_MINUTES, second=0, microsecond=0)


def _id(prefix: str, *parts: Any) -> str:
    return prefix + hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]


def _path(path: str) -> str:
    return strip_query(path)[:120]


class Window:
    """Comptes par tranche ; `closed` rend les événements des tranches finies"""

    def __init__(self, cluster: str):
        self.cluster = cluster
        self.scans: Dict[tuple, Dict[str, Any]] = {}
        self.not_found: Dict[tuple, Dict[str, Any]] = {}
        self.matches: Dict[tuple, Dict[str, Any]] = {}

    def add_access(self, ts: datetime, line: str, source: str) -> bool:
        entry = parse_access(line)
        if entry is None:
            return False
        t = tranche_of(ts)
        if entry["signature"]:
            g = self.scans.setdefault((entry["ip"], entry["signature"], t), {
                "count": 0, "paths": set(), "routes": set(), "statuses": {}, "ua": entry["ua"], "ts": ts,
                "source": source})
            g["count"] += 1
            if len(g["paths"]) < MAX_PATHS:
                g["paths"].add(_path(entry["path"]))
            route = entry.get("router") or entry.get("upstream")
            if route and route != "-":
                g["routes"].add(route[:80])
            g["statuses"][str(entry["status"])] = g["statuses"].get(str(entry["status"]), 0) + 1
        if entry["status"] == 404:
            c = self.not_found.setdefault((entry["ip"], t), {"count": 0, "paths": set(), "ua": entry["ua"],
                                                              "ts": ts, "source": source})
            c["count"] += 1
            if len(c["paths"]) < MAX_PATHS:
                c["paths"].add(_path(entry["path"]))
        return True

    def add_match(self, ts: datetime, pattern: Dict[str, Any], namespace: str, pod: str) -> None:
        g = self.matches.setdefault((pattern["name"], namespace, pod, tranche_of(ts)), {
            "count": 0, "ts": ts, "pattern": pattern})
        g["count"] += 1

    def closed(self, now: datetime) -> List[Dict[str, Any]]:
        limit = now - CLOSE_AFTER - timedelta(minutes=TRANCHE_MINUTES)
        events = []
        for (ip, signature, t), g in _pop(self.scans, limit, 2):
            events.append(self._event(_id("ing-", self.cluster, ip, signature, t.isoformat()), g, "SCANNER_PROBE",
                                      ip, {"signature": signature, "count": g["count"],
                                           "paths": sorted(g["paths"]), "routes": sorted(g["routes"]),
                                           "statuses": g["statuses"], "tranche": t.isoformat()}))
        for (ip, t), c in _pop(self.not_found, limit, 1):
            if c["count"] >= NOT_FOUND_THRESHOLD:
                events.append(self._event(_id("ing404-", self.cluster, ip, t.isoformat()), c, "NOT_FOUND_BURST",
                                          ip, {"count_404": c["count"], "paths": sorted(c["paths"]),
                                               "tranche": t.isoformat()}))
        for (name, namespace, pod, t), g in _pop(self.matches, limit, 3):
            p = g["pattern"]
            detail = {"pattern": name, "pod": pod, "namespace": namespace, "count": g["count"],
                      "tranche": t.isoformat()}
            if p.get("hint"):
                detail["hint"] = str(p["hint"])[:300]
            events.append({"type": "security", "event_id": _id("pat-", self.cluster, name, namespace, pod,
                                                                t.isoformat()),
                           "timestamp": g["ts"].isoformat(), "microservice": namespace,
                           "event_type": str(p.get("event_type") or "LOG_PATTERN")[:50].upper(),
                           "outcome": "failure", "details": {**detail, "source": "agent", "cluster": self.cluster}})
        return events

    def _event(self, event_id: str, g: Dict[str, Any], event_type: str, ip: str,
               detail: Dict[str, Any]) -> Dict[str, Any]:
        event = {"type": "security", "event_id": event_id, "timestamp": g["ts"].isoformat(),
                 "microservice": "ingress", "event_type": event_type, "outcome": "failure", "ip": ip[:45],
                 "details": {**detail, "ingress": g["source"], "source": "agent", "cluster": self.cluster}}
        if g["ua"] and g["ua"] != "-":
            event["user_agent"] = g["ua"][:500]
        return event


def _pop(groups: Dict[tuple, Dict[str, Any]], limit: datetime, tranche_index: int):
    done = [k for k in groups if k[tranche_index] <= limit]
    return [(k, groups.pop(k)) for k in done]


class LogReader:
    """Lit les nouvelles lignes des pods choisis, d'un passage à l'autre.

    `kube` fournit `pods(namespace, selector)` et `log(namespace, pod,
    container, since_seconds, limit_bytes)` (texte, lignes horodatées).
    """

    def __init__(self, kube, every: int):
        self.kube = kube
        self.every = every
        self.cursors: Dict[Tuple[str, str, str], datetime] = {}

    def lines(self, namespace: str, selector: str, container: Optional[str], now: datetime,
              reader_id: str = "") -> Iterable[Tuple[str, datetime, str]]:
        """(pod, horodatage, ligne) ; `reader_id` sépare les curseurs de deux
        lectures d'un même pod (source d'ingress et motif)"""
        pods = self.kube.pods(namespace, selector)
        seen = set()
        for pod in pods:
            key = (reader_id, namespace, pod)
            seen.add(key)
            cursor = self.cursors.get(key)
            since = min(MAX_SINCE, int((now - cursor).total_seconds()) + 2) if cursor else self.every + 5
            try:
                text = self.kube.log(namespace, pod, container, max(since, 1), MAX_BYTES)
            except Exception as e:  # noqa: BLE001 — pod parti, conteneur absent : passage suivant
                log.info("journal de %s/%s illisible (%s)", namespace, pod, type(e).__name__)
                continue
            last = cursor
            for raw in (text or "").splitlines():
                ts, line = split_timestamp(raw)
                if ts is None or (cursor and ts <= cursor):
                    continue
                last = ts if last is None or ts > last else last
                yield pod, ts, line
            if last:
                self.cursors[key] = last
        for key in [k for k in self.cursors if k[:2] == (reader_id, namespace) and k not in seen]:
            del self.cursors[key]


def collect(reader: LogReader, window: Window, sources: List[Dict[str, Any]],
            patterns: List[Dict[str, Any]], now: Optional[datetime] = None) -> Dict[str, Any]:
    """Un passage : lit les sources et motifs, rend les événements des tranches closes"""
    now = now or datetime.now(timezone.utc)
    stats = {"lines": 0, "access": 0, "matches": 0}
    for source in sources:
        label = f"{source['namespace']}/{source.get('selector') or '*'}"
        for _pod, ts, line in reader.lines(source["namespace"], source.get("selector", ""),
                                           source.get("container"), now, f"ingress:{label}"):
            stats["lines"] += 1
            stats["access"] += window.add_access(ts, line, label)
    for pattern in patterns:
        rx = pattern["regex"]
        for pod, ts, line in reader.lines(pattern["namespace"], pattern.get("selector", ""),
                                          pattern.get("container"), now, f"motif:{pattern['name']}"):
            stats["lines"] += 1
            if rx.search(line):
                stats["matches"] += 1
                window.add_match(ts, pattern, pattern["namespace"], pod)
    events = window.closed(now)
    return {**stats, "events": events}


def compile_patterns(raw: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for p in raw:
        if not isinstance(p, dict) or not p.get("name") or not p.get("namespace") or not p.get("match"):
            log.warning("motif de journal ignoré (name, namespace et match requis) : %r", p)
            continue
        try:
            out.append({**p, "regex": re.compile(str(p["match"]))})
        except re.error as e:
            log.warning("motif %s ignoré : %s", p["name"], e)
    return out
