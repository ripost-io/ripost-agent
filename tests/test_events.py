from ripost_agent import events, scrub

ERROR = {
    "error_id": "e1", "microservice": "file-manager", "user_id": 42,
    "exception": {"type": "FileNotFoundError", "module": "builtins",
                  "message": "Fichier 'contrat-dupont.pdf' introuvable",
                  "args": ["contrat-dupont.pdf"],
                  "traceback": 'Traceback...\n  open("contrat-dupont.pdf")\nFileNotFoundError: \'contrat-dupont.pdf\'',
                  "traceback_frames": [{"file": "app.py", "line": 3, "function": "lire", "locals": {"nom": "Dupont"}}]},
    "request": {"method": "POST", "url": "https://app.exemple.fr/api/documents?q=dupont&token=abc",
                "path": "/api/documents", "query_params": {"q": "dupont"},
                "headers": {"authorization": "Bearer xyz", "user-agent": "Mozilla"}, "body": {"nom": "Dupont"}},
    "response": {"status_code": 500},
    "additional_context": {"sql_context": {"statement": "SELECT * FROM clients WHERE nom = %s", "params": ["Dupont"]},
                           "password": "hunter2"},
}


def test_rien_de_l_utilisateur_ne_sort():
    out = events.error(ERROR)["payload"]
    text = str(out)
    for leak in ("Dupont", "dupont", "hunter2", "xyz", "abc"):
        assert leak not in text, leak
    assert out["exception"]["message"] == "Fichier '‹masqué›' introuvable"
    assert out["request"]["url"] == "https://app.exemple.fr/api/documents"
    assert out["request"]["query_params"] == ["q"]
    assert out["request"]["headers"] == {"authorization": scrub.MASK, "user-agent": "Mozilla"}
    # Ce qui sert au diagnostic reste
    assert out["exception"]["type"] == "FileNotFoundError" and out["response"]["status_code"] == 500
    assert out["exception"]["traceback_frames"][0] == {"file": "app.py", "line": 3, "function": "lire"}
    assert out["additional_context"]["sql_context"]["statement"].startswith("SELECT")


def test_evenement_de_securite():
    e = events.security({"event_id": "s1", "event_type": "login_failed", "outcome": "failure", "ip": "203.0.113.4",
                         "account_key": "ab12", "email": "a@b.fr", "details": {"token": "x", "reason": "mdp"}})
    assert e == {"type": "security", "event_id": "s1", "event_type": "LOGIN_FAILED", "outcome": "failure",
                 "ip": "203.0.113.4", "account_key": "ab12", "details": {"token": scrub.MASK, "reason": "mdp"}}
    assert events.security({"event_type": "X"}) is None          # sans identifiant : refusé


def test_signature_de_scanner_gardee_mais_pas_un_secret():
    out = events.security({"event_id": "s1", "event_type": "SCANNER_PROBE",
                           "details": {"signature": "dotenv", "paths": ["/.env"]}})
    assert out["details"]["signature"] == "dotenv"
    out = events.security({"event_id": "s2", "event_type": "WEBHOOK",
                           "details": {"signature": "sha256=9f86d081884c7d659a2feaa0c55ad015"}})
    assert out["details"]["signature"] == scrub.MASK
