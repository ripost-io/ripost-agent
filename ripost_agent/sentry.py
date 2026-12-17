"""
Entrée compatible Sentry : les applications gardent leur SDK Sentry et
changent seulement de DSN (http://<jeton>@ripost-agent.<espace>:8080/1).

L'agent lit les enveloppes (https://develop.sentry.dev/sdk/envelopes/) et
l'ancien point d'entrée /store/, ne garde que les événements d'erreur et les
convertit au format des erreurs qu'il envoie à Ripost (events.error). Avant
la conversion, sont retirés : utilisateur (adresse IP, e-mail, nom), cookies,
en-têtes hors liste blanche, corps de requête, variables locales des frames,
fils d'Ariane, extra. scrub.py passe ensuite comme pour toute erreur.

Sans dépendance réseau ni Kubernetes : testable seul.
"""
import base64
import binascii
import gzip
import hashlib
import json
import re
import uuid
import zlib
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

# Corps reçu (compressé ou non) et corps décompressé : bornes dures
MAX_BODY_BYTES = 1024 * 1024
MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024
# Événements traités par envoi (une enveloppe en porte normalement un seul)
MAX_EVENTS_PER_ENVELOPE = 5
MAX_FRAMES = 60
MAX_TAGS = 30
_TEXT_MAX = 2000

# Types d'élément d'enveloppe ignorés sans bruit (pas d'APM ni de sessions)
IGNORED_ITEM_TYPES = frozenset({
    "transaction", "session", "sessions", "client_report", "attachment",
    "profile", "profile_chunk", "replay_event", "replay_recording",
    "replay_video", "check_in", "statsd", "metric_meta", "span", "otel_log",
    "log", "user_report", "feedback",
})

# En-têtes de requête conservés (les autres, dont Authorization et Cookie,
# sont retirés)
KEPT_REQUEST_HEADERS = frozenset({
    "user-agent", "referer", "content-type", "accept", "accept-language",
    "host", "x-requested-with",
})

LEVEL_CATEGORIES = {"fatal": "critical", "critical": "critical", "error": "error",
                    "warning": "warning", "info": "info", "debug": "info"}


class EnvelopeError(ValueError):
    """Corps illisible (compression, JSON, enveloppe tronquée)"""


class BodyTooLarge(EnvelopeError):
    pass


# ---------------------------------------------------------------------------
# Décompression
# ---------------------------------------------------------------------------
def _bounded_zlib(data: bytes, wbits: int) -> bytes:
    decompressor = zlib.decompressobj(wbits)
    out = decompressor.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
    if len(out) > MAX_DECOMPRESSED_BYTES or decompressor.unconsumed_tail:
        raise BodyTooLarge("corps décompressé trop volumineux")
    return out


def is_compressed(content_encoding: Optional[str]) -> bool:
    """Vrai si le corps devra passer par un décodeur (tout sauf identity)"""
    return (content_encoding or "").strip().lower() not in ("", "identity")


def decode_body(body: bytes, content_encoding: Optional[str]) -> bytes:
    """Décompresse selon Content-Encoding (gzip, deflate, br ; identity ou
    absent : tel quel). Lève BodyTooLarge / EnvelopeError."""
    if len(body) > MAX_BODY_BYTES:
        raise BodyTooLarge("corps trop volumineux")
    encoding = (content_encoding or "").strip().lower()
    if encoding in ("", "identity"):
        if len(body) > MAX_DECOMPRESSED_BYTES:
            raise BodyTooLarge("corps trop volumineux")
        return body
    try:
        if encoding in ("gzip", "x-gzip"):
            return _bounded_zlib(body, 16 + zlib.MAX_WBITS)
        if encoding == "deflate":
            # « deflate » HTTP = flux zlib ; certains clients envoient du
            # deflate brut : les deux sont acceptés
            try:
                return _bounded_zlib(body, zlib.MAX_WBITS)
            except zlib.error:
                return _bounded_zlib(body, -zlib.MAX_WBITS)
        if encoding == "br":
            return _brotli_decompress(body)
    except BodyTooLarge:
        raise
    except (zlib.error, OSError, EOFError, gzip.BadGzipFile) as e:
        raise EnvelopeError(f"décompression {encoding} impossible : {e}")
    raise EnvelopeError(f"encodage non pris en charge : {encoding}")


def _brotli_decompress(body: bytes) -> bytes:
    try:
        import brotli
    except ImportError:
        raise EnvelopeError("encodage br non pris en charge (module brotli absent)")
    try:
        decompressor = brotli.Decompressor()
        out = decompressor.process(body)
    except brotli.error as e:
        raise EnvelopeError(f"décompression br impossible : {e}")
    if len(out) > MAX_DECOMPRESSED_BYTES:
        raise BodyTooLarge("corps décompressé trop volumineux")
    return out


# ---------------------------------------------------------------------------
# Enveloppe
# ---------------------------------------------------------------------------
def _json_line(raw: bytes) -> dict:
    raw = raw.strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise EnvelopeError(f"en-tête JSON illisible : {e}")
    if not isinstance(value, dict):
        raise EnvelopeError("en-tête JSON attendu (objet)")
    return value


def parse_envelope(data: bytes) -> tuple:
    """(en-tête de l'enveloppe, [(en-tête de l'élément, charge en octets)])"""
    newline = data.find(b"\n")
    header_raw, pos = (data, len(data)) if newline < 0 else (data[:newline], newline + 1)
    envelope_header = _json_line(header_raw)
    items = []
    size = len(data)
    while pos < size:
        newline = data.find(b"\n", pos)
        line_end = size if newline < 0 else newline
        item_header_raw = data[pos:line_end]
        pos = line_end + 1
        if not item_header_raw.strip():
            continue  # lignes vides entre éléments (tolérées)
        item_header = _json_line(item_header_raw)
        length = item_header.get("length")
        if length is not None:
            try:
                length = int(length)
            except (TypeError, ValueError):
                raise EnvelopeError("longueur d'élément invalide")
            if length < 0 or pos + length > size:
                raise EnvelopeError("élément tronqué")
            payload = data[pos:pos + length]
            pos += length
            if pos < size and data[pos:pos + 1] == b"\n":
                pos += 1
        else:
            newline = data.find(b"\n", pos)
            end = size if newline < 0 else newline
            payload = data[pos:end]
            pos = end + 1
        items.append((item_header, payload))
    return envelope_header, items


def events_from_envelope(data: bytes) -> tuple:
    """(identifiant d'événement de l'enveloppe, [événements], nombre
    d'éléments ignorés). Seuls les éléments `event` sont rendus."""
    envelope_header, items = parse_envelope(data)
    events, ignored = [], 0
    for item_header, payload in items:
        item_type = str(item_header.get("type") or "")
        if item_type != "event" or len(events) >= MAX_EVENTS_PER_ENVELOPE:
            ignored += 1
            continue
        try:
            event = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise EnvelopeError(f"événement illisible : {e}")
        if isinstance(event, dict):
            events.append(event)
    event_id = envelope_header.get("event_id") or (events[0].get("event_id") if events else None)
    return _clean_event_id(event_id), events, ignored


def event_from_store(data: bytes) -> dict:
    """Charge de l'ancien point d'entrée /store/ : un événement JSON, ou
    (anciens SDK, raven-php) base64 d'un flux zlib"""
    try:
        event = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        try:
            event = json.loads(_bounded_zlib(base64.b64decode(data, validate=True),
                                             zlib.MAX_WBITS).decode("utf-8"))
        except BodyTooLarge:
            raise
        except (ValueError, zlib.error, UnicodeDecodeError, binascii.Error):
            raise EnvelopeError(f"événement illisible : {e}")
    if not isinstance(event, dict):
        raise EnvelopeError("événement JSON attendu (objet)")
    return event


def _clean_event_id(value) -> Optional[str]:
    text = str(value or "").replace("-", "").lower()
    return text if re.fullmatch(r"[0-9a-f]{32}", text) else None


def event_id_of(event: dict) -> str:
    return _clean_event_id(event.get("event_id")) or uuid.uuid4().hex


# ---------------------------------------------------------------------------
# Authentification (clé publique du DSN)
# ---------------------------------------------------------------------------
_AUTH_PAIR = re.compile(r"(sentry_[a-z_]+)\s*=\s*([^,\s]+)")


def sentry_key_from(auth_header: Optional[str], query_key: Optional[str],
                    envelope_dsn: Optional[str] = None) -> Optional[str]:
    """Clé publique : en-tête X-Sentry-Auth (« Sentry sentry_key=…, … »),
    sinon ?sentry_key=, sinon le DSN porté par l'en-tête de l'enveloppe"""
    if auth_header:
        pairs = dict(_AUTH_PAIR.findall(auth_header))
        if pairs.get("sentry_key"):
            return pairs["sentry_key"].strip()
    if query_key:
        return query_key.strip()
    if envelope_dsn:
        username = urlsplit(str(envelope_dsn)).username
        if username:
            return username
    return None


def envelope_dsn(data: bytes) -> Optional[str]:
    """DSN de l'en-tête d'enveloppe, sans lever (authentification de repli)"""
    try:
        header = _json_line(data[:data.find(b"\n")] if b"\n" in data else data)
    except EnvelopeError:
        return None
    dsn = header.get("dsn")
    return str(dsn) if dsn else None


# ---------------------------------------------------------------------------
# Conversion au format d'ingestion
# ---------------------------------------------------------------------------
def _text(value, limit: int = _TEXT_MAX) -> Optional[str]:
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return text[:limit]


def _timestamp(value) -> str:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass
    return datetime.now(timezone.utc).isoformat()


def _values(block) -> list:
    """`exception` / `threads` : {values: [...]} ou directement une liste"""
    if isinstance(block, dict):
        block = block.get("values")
    return [v for v in block or [] if isinstance(v, dict)]


def _main_exception(event: dict) -> Optional[dict]:
    values = _values(event.get("exception"))
    # La dernière valeur est l'exception levée en dernier (celle affichée)
    return values[-1] if values else None


def normalize_frames(stacktrace) -> list:
    """Pile normalisée, de l'appel le plus ancien au plus récent, sans
    variables locales : [{filename, function, line_number, colno, module,
    in_app, context_line}]"""
    frames = (stacktrace or {}).get("frames") if isinstance(stacktrace, dict) else None
    out = []
    for frame in [f for f in frames or [] if isinstance(f, dict)][-MAX_FRAMES:]:
        out.append({
            "filename": _text(frame.get("filename") or frame.get("abs_path"), 500),
            "abs_path": _text(frame.get("abs_path"), 500),
            "function": _text(frame.get("function"), 200),
            "module": _text(frame.get("module") or frame.get("package"), 200),
            "line_number": frame.get("lineno"),
            "colno": frame.get("colno"),
            "in_app": frame.get("in_app"),
            "context_line": _text(frame.get("context_line"), 300),
        })
    return out


def _top_app_frame(frames: list) -> Optional[dict]:
    """Frame applicative la plus haute (la plus récente marquée in_app), à
    défaut la plus récente"""
    for frame in reversed(frames):
        if frame.get("in_app"):
            return frame
    return frames[-1] if frames else None


def _traceback_text(exc_type: str, message: str, frames: list) -> Optional[str]:
    if not frames:
        return None
    lines = ["Traceback (most recent call last):"]
    for frame in frames:
        where = frame.get("filename") or frame.get("module") or "?"
        lines.append(f'  File "{where}", line {frame.get("line_number") or "?"}, '
                     f'in {frame.get("function") or "?"}')
        if frame.get("context_line"):
            lines.append(f"    {frame['context_line'].strip()}")
    lines.append(f"{exc_type}: {message}" if message else exc_type)
    return "\n".join(lines)


_DIGITS = re.compile(r"\d+")
_HEXISH = re.compile(r"\b[0-9a-f]{8,}\b", re.I)


def error_hash_for(platform: str, exc_type: str, message: str, frames: list,
                   fingerprint=None) -> str:
    """Empreinte stable : `fingerprint` du SDK s'il est explicite ; sinon
    type + frame applicative la plus haute ; sans pile, type + message dont
    les nombres et identifiants sont gommés"""
    if isinstance(fingerprint, list) and fingerprint and fingerprint != ["{{ default }}"]:
        basis = "fp|" + "|".join(str(part) for part in fingerprint)
    else:
        top = _top_app_frame(frames)
        if top:
            where = top.get("module") or top.get("filename") or ""
            basis = f"{exc_type}|{where}|{top.get('function') or ''}"
        else:
            normalized = _DIGITS.sub("N", _HEXISH.sub("X", message or ""))[:300]
            basis = f"{exc_type}|{normalized}"
    return hashlib.sha256(f"sentry|{platform}|{basis}".encode("utf-8")).hexdigest()


def _clean_request(request) -> tuple:
    """(bloc request du format d'ingestion, chemin) sans cookies, corps ni
    en-têtes porteurs d'identifiants"""
    if not isinstance(request, dict):
        return None, None
    url = _text(request.get("url"), 1000) or ""
    parts = urlsplit(url)
    path = parts.path or None
    headers = request.get("headers")
    if isinstance(headers, list):  # [[nom, valeur], ...] (format accepté par Sentry)
        headers = {str(pair[0]): pair[1] for pair in headers
                   if isinstance(pair, (list, tuple)) and len(pair) == 2}
    kept_headers = {}
    if isinstance(headers, dict):
        for name, value in headers.items():
            if str(name).lower() in KEPT_REQUEST_HEADERS:
                if isinstance(value, list):  # SDK PHP : {nom: [valeurs]}
                    value = ", ".join(str(v) for v in value)
                kept_headers[str(name)] = _text(value, 300)
    query = request.get("query_string")
    query_params = None
    if isinstance(query, str) and query:
        query_params = dict(parse_qsl(query, keep_blank_values=True))
    elif isinstance(query, dict):
        query_params = {str(k): v for k, v in query.items()}
    elif isinstance(query, list):
        query_params = {str(p[0]): p[1] for p in query
                        if isinstance(p, (list, tuple)) and len(p) == 2}
    if not query_params and parts.query:
        query_params = dict(parse_qsl(parts.query, keep_blank_values=True))
    clean_url = parts._replace(query="", fragment="").geturl() if url else None
    block = {
        "method": _text(request.get("method"), 10),
        "url": clean_url,
        "path": path,
        "query_params": query_params or None,
        "headers": kept_headers or None,
    }
    return block, path


def _context(contexts: dict, key: str) -> Optional[str]:
    block = contexts.get(key) if isinstance(contexts, dict) else None
    if not isinstance(block, dict):
        return None
    name = block.get("name") or block.get("type")
    version = block.get("version")
    text = " ".join(str(p) for p in (name, version) if p)
    return text[:100] or None


def event_to_ingest(event: dict) -> dict:
    """Événement Sentry -> erreur au format de l'agent (events.error)"""
    platform = re.sub(r"[^a-z0-9_.-]", "", str(event.get("platform") or "other").lower())[:40] or "other"
    level = str(event.get("level") or "error").lower()
    exception = _main_exception(event)
    if exception is not None:
        exc_type = _text(exception.get("type"), 200) or "Error"
        message = _text(exception.get("value")) or ""
        module = _text(exception.get("module"), 200)
        frames = normalize_frames(exception.get("stacktrace"))
        mechanism = exception.get("mechanism") if isinstance(exception.get("mechanism"), dict) else {}
    else:
        logentry = event.get("logentry") or event.get("message")
        if isinstance(logentry, dict):
            message = _text(logentry.get("formatted") or logentry.get("message")) or ""
        else:
            message = _text(logentry) or ""
        exc_type = f"message:{level}"
        module = None
        mechanism = {}
        # Pile des threads (capture_message avec attach_stacktrace)
        frames = []
        for thread in _values(event.get("threads")):
            if thread.get("stacktrace"):
                frames = normalize_frames(thread.get("stacktrace"))
                break
    if not message and exception is None:
        message = "(événement sans message)"

    contexts = event.get("contexts") if isinstance(event.get("contexts"), dict) else {}
    request_block, path = _clean_request(event.get("request"))
    sdk = event.get("sdk") if isinstance(event.get("sdk"), dict) else {}
    tags = event.get("tags")
    if isinstance(tags, list):
        tags = {str(p[0]): p[1] for p in tags if isinstance(p, (list, tuple)) and len(p) == 2}
    tags = {str(k)[:64]: _text(v, 200) for k, v in list((tags or {}).items())[:MAX_TAGS]} \
        if isinstance(tags, dict) else {}
    user = event.get("user") if isinstance(event.get("user"), dict) else {}
    status_code = None
    response = contexts.get("response") if isinstance(contexts.get("response"), dict) else {}
    if isinstance(response.get("status_code"), int):
        status_code = response["status_code"]

    runtime = _context(contexts, "runtime")
    environment = {
        "release": _text(event.get("release"), 200),
        "environment": _text(event.get("environment"), 100),
        "runtime": runtime,
        "browser": _context(contexts, "browser"),
        "os": _context(contexts, "os"),
        "server_name": _text(event.get("server_name"), 200),
        # Champs historiques du format d'ingestion (colonnes de Log)
        "platform": runtime or platform,
        "platform_system": _context(contexts, "os") or _context(contexts, "browser"),
        "platform_release": _text(event.get("release"), 100),
    }
    if runtime and runtime.lower().startswith(("python", "cpython")):
        environment["python_version"] = runtime.split(" ", 1)[-1][:100]

    event_id = event_id_of(event)
    error_hash = error_hash_for(platform, exc_type, message, frames, event.get("fingerprint"))
    payload = {
        "timestamp": _timestamp(event.get("timestamp")),
        "error_id": f"sentry_{event_id}",
        "microservice": f"sentry:{platform}",
        "error_category": LEVEL_CATEGORIES.get(level, "error"),
        "error_hash": error_hash,
        "exception": {
            "type": exc_type,
            "module": module,
            "message": message,
            "traceback": _traceback_text(exc_type, message, frames),
            "traceback_frames": frames or None,
        },
        "environment": {k: v for k, v in environment.items() if v},
        "additional_context": {
            "source": "sentry",
            "http_category": ("5xx_server_error" if status_code and status_code >= 500
                              else "4xx_client_error" if status_code and status_code >= 400
                              else None),
            "event_id": event_id,
            "level": level,
            "logger": _text(event.get("logger"), 200),
            "transaction": _text(event.get("transaction"), 300),
            "handled": mechanism.get("handled"),
            "mechanism": _text(mechanism.get("type"), 100),
            "sdk": {"name": _text(sdk.get("name"), 100), "version": _text(sdk.get("version"), 50)},
            "tags": tags or None,
            # Seul l'identifiant applicatif de l'utilisateur est gardé :
            # adresse IP, e-mail et nom sont retirés avant stockage
            "user_id": _text(user.get("id"), 64) if user.get("id") is not None else None,
        },
    }
    if request_block:
        payload["request"] = request_block
    if status_code:
        payload["response"] = {"status_code": status_code}
    return payload
