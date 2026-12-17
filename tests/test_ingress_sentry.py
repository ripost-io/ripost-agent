import gzip
import json
from datetime import datetime, timedelta, timezone

from ripost_agent import ingress
from ripost_agent.config import Config
from ripost_agent.main import Agent

from test_agent import FakeClient, FakeKube

T0 = datetime(2026, 12, 17, 19, 3, tzinfo=timezone.utc)


def access(ip, path, status=404, ua="Mozilla/5.0 zgrab"):
    return (f'{ip} - - [17/Dec/2026:19:03:00 +0000] "GET {path} HTTP/1.1" {status} 19 "-" "{ua}" 42 '
            f'"websecure-site@kubernetescrd" "http://10.42.0.5:80" 1ms')


def stamp(ts, line):
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%S')}.123456789Z {line}"


class LogKube(FakeKube):
    def __init__(self):
        self.logs = {}      # (namespace, pod) -> [lignes horodatées]
        self.calls = []

    def pods(self, namespace, selector):
        return sorted(pod for ns, pod in self.logs if ns == namespace)

    def log(self, namespace, pod, container, since_seconds, limit_bytes):
        self.calls.append((namespace, pod, since_seconds))
        return "\n".join(self.logs[(namespace, pod)])


def test_sondes_et_rafales_de_404_par_tranche_close():
    kube = LogKube()
    lines = [access("1.2.3.4", "/wp-login.php"), access("1.2.3.4", "/.env?x=secret"),
             access("1.2.3.4", "/.env.local")]
    lines += [access("5.6.7.8", f"/jurisprudence/{i}?q=dupont") for i in range(60)]
    lines += [access("9.9.9.9", "/", status=200)]
    kube.logs[("kube-system", "traefik-1")] = [stamp(T0 + timedelta(seconds=i), l) for i, l in enumerate(lines)]
    reader, window = ingress.LogReader(kube, 60), ingress.Window("legal")
    sources = [{"namespace": "kube-system", "selector": "app.kubernetes.io/name=traefik"}]

    # Tranche 19:00-19:10 pas encore close : rien n'est envoyé
    first = ingress.collect(reader, window, sources, [], now=T0 + timedelta(minutes=2))
    assert first["access"] == len(lines) and first["events"] == []

    # Lignes déjà lues : pas recomptées au passage suivant
    done = ingress.collect(reader, window, sources, [], now=T0 + timedelta(minutes=8))
    assert done["lines"] == 0 and done["events"] == []
    events = ingress.collect(reader, window, sources, [], now=T0 + timedelta(minutes=9, seconds=91))["events"]
    by_type = {}
    for e in events:
        by_type.setdefault(e["event_type"], []).append(e)
    scans = {e["details"]["signature"]: e for e in by_type["SCANNER_PROBE"]}
    assert set(scans) == {"wordpress", "dotenv"}
    assert scans["dotenv"]["details"]["count"] == 2 and scans["dotenv"]["ip"] == "1.2.3.4"
    burst = by_type["NOT_FOUND_BURST"]
    assert len(burst) == 1 and burst[0]["ip"] == "5.6.7.8" and burst[0]["details"]["count_404"] == 60
    # Chaînes de requête jamais envoyées
    assert "secret" not in json.dumps(events) and "dupont" not in json.dumps(events)
    assert scans["dotenv"]["details"]["routes"] == ["websecure-site@kubernetescrd"]
    # Identifiant stable : la même tranche donne le même événement
    assert scans["dotenv"]["event_id"].startswith("ing-")


def test_motif_dans_les_journaux_d_application():
    kube = LogKube()
    kube.logs[("app", "site-abc")] = [stamp(T0, "Error: Server Reference ID did not match"),
                                      stamp(T0, "GET / 200")]
    kube.logs[("kube-system", "traefik-1")] = []
    pattern = ingress.compile_patterns([{"name": "server-action", "namespace": "app", "selector": "type=web",
                                         "match": "Server Reference ID did not match",
                                         "event_type": "server_action_probe", "hint": "vérifier Next.js"}])
    reader, window = ingress.LogReader(kube, 60), ingress.Window("legal")
    ingress.collect(reader, window, [], pattern, now=T0 + timedelta(minutes=1))
    events = ingress.collect(reader, window, [], pattern, now=T0 + timedelta(minutes=12))["events"]
    assert [(e["event_type"], e["details"]["pod"], e["details"]["count"]) for e in events] == [
        ("SERVER_ACTION_PROBE", "site-abc", 1)]


def test_curseur_par_pod_et_lecture_bornee():
    kube = LogKube()
    kube.logs[("kube-system", "traefik-1")] = [stamp(T0, access("1.2.3.4", "/.git/config"))]
    reader = ingress.LogReader(kube, 60)
    assert len(list(reader.lines("kube-system", "", None, T0 + timedelta(seconds=30), "a"))) == 1
    # Un autre lecteur du même pod a son propre curseur
    assert len(list(reader.lines("kube-system", "", None, T0 + timedelta(seconds=30), "b"))) == 1
    assert list(reader.lines("kube-system", "", None, T0 + timedelta(hours=2), "a")) == []
    assert kube.calls[-1][2] == ingress.MAX_SINCE
    del kube.logs[("kube-system", "traefik-1")]
    list(reader.lines("kube-system", "", None, T0 + timedelta(hours=2), "a"))
    assert ("a", "kube-system", "traefik-1") not in reader.cursors


def _envelope(event, dsn=None):
    header = {"event_id": event["event_id"], **({"dsn": dsn} if dsn else {})}
    payload = json.dumps(event).encode()
    return b"\n".join([json.dumps(header).encode(), json.dumps({"type": "event", "length": len(payload)}).encode(),
                       payload, json.dumps({"type": "transaction"}).encode(), b"{}"])


SENTRY_EVENT = {
    "event_id": "0123456789abcdef0123456789abcdef", "platform": "python", "level": "error",
    "exception": {"values": [{"type": "ValueError", "value": "Client 'Dupont' inconnu",
                              "stacktrace": {"frames": [{"filename": "app.py", "function": "lire", "lineno": 3,
                                                         "in_app": True, "vars": {"nom": "Dupont"}}]}}]},
    "request": {"method": "POST", "url": "https://app.exemple.fr/api/clients?nom=Dupont",
                "headers": {"Cookie": "s=1", "User-Agent": "Mozilla"}, "data": {"nom": "Dupont"}},
    "user": {"id": "42", "email": "dupont@exemple.fr", "ip_address": "1.2.3.4"},
    "breadcrumbs": {"values": [{"message": "Dupont"}]},
}


def test_entree_sentry(tmp_path):
    client = FakeClient(str(tmp_path))
    agent = Agent(Config(token="ra_x", ingest_token="cle", spool_dir=str(tmp_path)), kube=FakeKube(), client=client)
    body = _envelope(SENTRY_EVENT)
    # Clé absente ou fausse : refusé ; compressé sans clé : refusé avant décompression
    assert agent.receive_sentry(False, body, None, None, None)[0] == 401
    assert agent.receive_sentry(False, b"pas du gzip", "gzip", None, None)[0] == 401
    assert agent.receive_sentry(False, body, None, "Sentry sentry_key=autre", None)[0] == 401
    code, reply = agent.receive_sentry(False, gzip.compress(body), "gzip", "Sentry sentry_key=cle, sentry_version=7",
                                       None)
    assert code == 200 and reply == {"id": SENTRY_EVENT["event_id"]}
    # Clé portée par le DSN de l'enveloppe, et ancien /store/
    assert agent.receive_sentry(False, _envelope(SENTRY_EVENT, "http://cle@agent:8080/1"), None, None, None)[0] == 200
    assert agent.receive_sentry(True, json.dumps(SENTRY_EVENT).encode(), None, None, "cle")[0] == 200
    client.flush()
    sent = client.sent[0][1]["events"]
    assert len(sent) == 3 and {e["type"] for e in sent} == {"log"}
    payload = sent[0]["payload"]
    assert "Dupont" not in json.dumps(sent) and "1.2.3.4" not in json.dumps(sent)
    assert payload["exception"]["type"] == "ValueError"
    assert payload["exception"]["message"] == "Client '‹masqué›' inconnu"
    assert payload["request"]["query_params"] == ["nom"]
    assert payload["additional_context"]["user_id"] == "42"
    assert agent.health["sentry"]["received"] == 3


def test_route_sentry_par_http(tmp_path):
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from ripost_agent.main import make_handler

    agent = Agent(Config(token="ra_x", ingest_token="cle", spool_dir=str(tmp_path)), kube=FakeKube(),
                  client=FakeClient(str(tmp_path)))
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(agent))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/api/1/envelope/?sentry_key=cle"
        req = urllib.request.Request(url, data=_envelope(SENTRY_EVENT), method="POST",
                                     headers={"Content-Type": "application/x-sentry-envelope"})
        with urllib.request.urlopen(req) as response:
            assert json.loads(response.read()) == {"id": SENTRY_EVENT["event_id"]}
        assert agent.client.pending() == 1
    finally:
        server.shutdown()


def test_ingress_relaye_ignore_quand_l_agent_le_lit(tmp_path):
    client = FakeClient(str(tmp_path))
    relayed = {"event_id": "scan-1", "event_type": "SCANNER_PROBE", "microservice": "ingress"}
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path)), kube=FakeKube(), client=client)
    assert agent.receive("security", relayed) and client.pending() == 1
    agent = Agent(Config(token="ra_x", spool_dir=str(tmp_path / "b"),
                         ingress_sources=[{"namespace": "kube-system"}]), kube=FakeKube(),
                  client=FakeClient(str(tmp_path / "b")))
    assert agent.receive("security", relayed) and agent.client.pending() == 0
    assert agent.receive("security", {**relayed, "event_id": "h1", "microservice": "sentinel"})
    assert agent.client.pending() == 1 and agent.health["security"]["ingress_ignored"] == 1
