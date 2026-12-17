from ripost_agent import falco, images


def report(rs="web-7d9f8c6b5", kind="ReplicaSet"):
    return {"metadata": {"namespace": "app", "labels": {"trivy-operator.resource.kind": kind,
                                                        "trivy-operator.resource.name": rs,
                                                        "trivy-operator.container.name": "web"}},
            "report": {"registry": {"server": "registry.exemple.fr"},
                       "artifact": {"repository": "acme/web", "tag": "1.2"},
                       "vulnerabilities": [
                           {"vulnerabilityID": "CVE-1", "resource": "openssl", "installedVersion": "3.0.1",
                            "fixedVersion": "3.0.2", "severity": "HIGH"},
                           {"vulnerabilityID": "CVE-2", "resource": "zlib", "severity": "CRITICAL"},
                           {"vulnerabilityID": "CVE-3", "resource": "bash", "fixedVersion": "5", "severity": "LOW"}]}}


def test_failles_corrigeables_des_revisions_en_service():
    found = images.collect([report(), report(rs="web-old")], [], {("app", "web-7d9f8c6b5")})
    assert [(v["image"], v["cve"], v["package"], v["severity"]) for v in found["vulnerabilities"]] == [
        ("registry.exemple.fr/acme/web", "CVE-1", "openssl", "high")]


def test_pages_suivies():
    calls = []

    def list_page(**kwargs):
        calls.append(kwargs)
        return {"items": [1], "metadata": {"continue": "x"}} if len(calls) == 1 else {"items": [2], "metadata": {}}
    assert list(images.pages(list_page)) == [1, 2]
    assert calls[1]["_continue"] == "x"


def test_falco_ne_laisse_sortir_ni_commande_ni_fichier():
    event = falco.normalize({
        "rule": "Execute binary from writable dir", "priority": "Critical", "time": "2026-12-17T12:00:00Z",
        "output": "exe=/tmp/x cmd=/tmp/x --password secret", "tags": ["process"],
        "output_fields": {"k8s.ns.name": "app", "k8s.pod.name": "web-1", "proc.exepath": "/tmp/x",
                          "proc.cmdline": "/tmp/x --password secret", "fd.name": "/data/dossier-client.pdf"}})
    assert event["severity"] == "critical"
    assert event["fields"] == {"k8s.ns.name": "app", "k8s.pod.name": "web-1", "proc.exepath": "/tmp/x"}
    assert "secret" not in str(event) and "dossier-client" not in str(event)
    assert falco.normalize({"hello": 1}) is None


def test_l_agent_qui_lit_l_api_n_est_pas_suspect():
    alert = {"rule": "Contact K8S API Server From Container", "priority": "Notice",
             "output_fields": {"k8s.ns.name": "ripost-agent", "k8s.pod.name": "ripost-agent-5d8f-abcde"}}
    assert falco.normalize(alert, own_pod="ripost-agent-5d8f-abcde") is None
    # Un autre pod qui contacte l'API reste signalé
    assert falco.normalize(alert, own_pod="autre") is not None
