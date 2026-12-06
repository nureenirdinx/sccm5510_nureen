"""
messaging_server.py — relay server with security checks.

Security design summary
-----------------------
- Transport: HTTPS with a self-signed cert generated once and written to
  server_cert.pem (public) / server_key.pem (0600, private). Clients pin the
  cert via {"verify": "server_cert.pem"} (SR1).
- Request auth: every authenticated request carries X-Client-Id, X-Timestamp,
  X-Nonce, X-Signature. Signature is Ed25519 over
  ("auth-v1", method, path, timestamp, nonce, body), verified against the
  caller's registered sign_pub. Timestamps outside ±30 s rejected. Reused
  nonces (within 60 s) rejected (SR2, blocks replay).
- Registration: client_id must equal base64url(sha256("client-id" || sign_pub
  || agree_pub)). Blocks ID squatting (SR4).
- Envelopes: envelope["from"] must equal the authenticated caller (SR2,
  blocks sender forgery).

--insecure weakens each of the above. See per-function guards and README.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


INSECURE = False
MAX_BODY_BYTES = 64 * 1024
SERVER_CERT_FILE = "server_cert.pem"
SERVER_KEY_FILE  = "server_key.pem"
AUTH_WINDOW_SECONDS = 30
NONCE_RETENTION_SECONDS = 60


# ===========================================================================
# Helpers (provided)
# ===========================================================================

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def encode_fields(label: str, *fields) -> bytes:
    out = bytearray()
    for item in (label, *fields):
        if isinstance(item, str):
            item = item.encode("utf-8")
        out += len(item).to_bytes(4, "big") + item
    return bytes(out)


class APIError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class Request:
    def __init__(self, method, path, arg, headers, body, raw_body=b""):
        self.method, self.path, self.arg, self.headers = method, path, arg, headers
        self.body, self.raw_body = body, raw_body


# ===========================================================================
# Server state
# ===========================================================================

LOCK = threading.Lock()
USERS = {}
NAMES = {}
MAILBOXES = {}
SEEN_NONCES = {}   # nonce_bytes -> timestamp of first use


# ---------------------------------------------------------------------------
# Task 7 — TLS
# ---------------------------------------------------------------------------

def setup_server_security(httpd: ThreadingHTTPServer, host: str) -> ThreadingHTTPServer:
    """
    Generate a self-signed cert for `host` (once; reused on restart), then wrap
    the server socket in TLS. In --insecure, return the plain server.
    """
    if INSECURE:
        return httpd

    if not (os.path.exists(SERVER_CERT_FILE) and os.path.exists(SERVER_KEY_FILE)):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host or "localhost")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(host or "localhost")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )

        with open(SERVER_KEY_FILE, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        os.chmod(SERVER_KEY_FILE, 0o600)

        with open(SERVER_CERT_FILE, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(SERVER_CERT_FILE, SERVER_KEY_FILE)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd


# ---------------------------------------------------------------------------
# Task 5 — caller identification (server side of signed requests)
# ---------------------------------------------------------------------------

def get_caller(req: Request) -> str:
    """
    Return the authenticated caller, or raise APIError(401).
    Structural checks (headers present, caller registered) always run.
    Signature + replay checks are skipped in --insecure.
    """
    claimed = req.headers.get("X-Client-Id")
    if not claimed:
        raise APIError(401, "missing X-Client-Id")
    with LOCK:
        user = USERS.get(claimed)
    if user is None:
        raise APIError(401, "unknown caller")

    if INSECURE:
        return claimed

    ts_str    = req.headers.get("X-Timestamp")
    nonce_str = req.headers.get("X-Nonce")
    sig_str   = req.headers.get("X-Signature")
    if not (ts_str and nonce_str and sig_str):
        raise APIError(401, "missing auth headers")

    try:
        ts    = int(ts_str)
        nonce = b64d(nonce_str)
        sig   = b64d(sig_str)
    except (ValueError, TypeError):
        raise APIError(401, "invalid auth header format")

    now = int(time.time())
    if abs(now - ts) > AUTH_WINDOW_SECONDS:
        raise APIError(401, "timestamp outside allowed window")

    with LOCK:
        # prune old nonces
        for n in list(SEEN_NONCES.keys()):
            if now - SEEN_NONCES[n] > NONCE_RETENTION_SECONDS:
                del SEEN_NONCES[n]
        if nonce in SEEN_NONCES:
            raise APIError(401, "replayed nonce")
        SEEN_NONCES[nonce] = ts

    signed = encode_fields("auth-v1", req.method, req.path, ts_str, nonce, req.raw_body)
    try:
        pub = Ed25519PublicKey.from_public_bytes(b64d(user["public_info"]["sign_pub"]))
        pub.verify(sig, signed)
    except Exception:
        raise APIError(401, "invalid signature")

    return claimed


# ===========================================================================
# Endpoints (provided)
# ===========================================================================

def handle_register(req: Request) -> dict:
    try:
        client_id = str(req.body["client_id"])
        name = str(req.body["name"])
        public_info = req.body["public_info"]
    except (KeyError, TypeError):
        raise APIError(400, "malformed registration")
    if not client_id or any(c.isspace() for c in client_id):
        raise APIError(400, "client IDs must be non-empty and contain no whitespace")
    if not (1 <= len(name) <= 32) or not name.isprintable():
        raise APIError(400, "invalid username")
    if not isinstance(public_info, dict):
        raise APIError(400, "public_info must be a JSON object")

    record = {"name": name, "public_info": public_info}
    with LOCK:
        if USERS.get(client_id) == record:
            return {"client_id": client_id}
    check_registration(client_id, name, public_info)
    with LOCK:
        if client_id in USERS:
            raise APIError(409, "client ID already registered")
        if name in NAMES:
            raise APIError(409, "username already taken")
        USERS[client_id] = record
        NAMES[name] = client_id
        MAILBOXES[client_id] = []
    return {"client_id": client_id}


def handle_lookup(req: Request) -> dict:
    get_caller(req)
    with LOCK:
        record = USERS.get(req.arg)
    if record is None:
        raise APIError(404, "unknown client")
    return {"client_id": req.arg, **record}


def handle_send(req: Request) -> dict:
    caller = get_caller(req)
    envelope = req.body
    check_envelope(caller, envelope)
    recipient = envelope.get("to")
    with LOCK:
        if recipient not in MAILBOXES:
            raise APIError(404, "unknown recipient")
        MAILBOXES[recipient].append(envelope)
    return {"status": "queued"}


def handle_receive(req: Request) -> dict:
    caller = get_caller(req)
    with LOCK:
        envelopes = MAILBOXES.get(caller, [])
        MAILBOXES[caller] = []
    return {"envelopes": envelopes}


ROUTES = {
    ("POST", "/register"): handle_register,
    ("GET",  "/lookup/"): handle_lookup,
    ("POST", "/send"):     handle_send,
    ("GET",  "/receive"):  handle_receive,
}


# ===========================================================================
# Task 2 — server-side ID ↔ key binding
# ===========================================================================

def check_registration(client_id: str, name: str, public_info: dict) -> None:
    try:
        sign_pub  = b64d(public_info["sign_pub"])
        agree_pub = b64d(public_info["agree_pub"])
    except (KeyError, TypeError, ValueError, AttributeError):
        raise APIError(400, "public_info must contain sign_pub and agree_pub (b64)")

    if not INSECURE:
        digest = hashlib.sha256(
            encode_fields("client-id", sign_pub, agree_pub)
        ).digest()
        expected = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        if expected != client_id:
            raise APIError(400, "client ID does not match public keys")


# ===========================================================================
# Task 6 — envelope access control
# ===========================================================================

def check_envelope(caller: str, envelope: dict) -> None:
    if INSECURE:
        return
    if not isinstance(envelope, dict):
        raise APIError(400, "envelope must be a JSON object")
    if envelope.get("from") != caller:
        raise APIError(403, "envelope from does not match caller")


# ===========================================================================
# HTTP handling (provided)
# ===========================================================================

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _find_route(self, method, path):
        if (method, path) in ROUTES:
            return ROUTES[(method, path)], ""
        for (m, prefix), handler in ROUTES.items():
            if m == method and prefix.endswith("/") and path.startswith(prefix) and len(path) > len(prefix):
                return handler, path[len(prefix):]
        raise APIError(404, "not found")

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY_BYTES:
            raise APIError(413, "request too large")
        if length == 0:
            return b"", {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise APIError(400, "invalid JSON")
        if not isinstance(data, dict):
            raise APIError(400, "expected a JSON object")
        return raw, data

    def _send_json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _dispatch(self, method: str) -> None:
        try:
            path = self.path.split("?")[0]
            handler, arg = self._find_route(method, path)
            raw, body = self._read_body()
            self._send_json(200, handler(Request(method, path, arg, self.headers, body, raw)))
        except APIError as e:
            self._send_json(e.status, {"error": e.message})
        except Exception as e:
            print(f"[server] internal error: {e!r}")
            self._send_json(500, {"error": "internal error"})

    def do_GET(self):  self._dispatch("GET")
    def do_POST(self): self._dispatch("POST")

    def log_message(self, fmt, *args):
        host, port = self.client_address
        print(f"[server] {host}:{port} {fmt % args}")


# ===========================================================================
# Main
# ===========================================================================

def main():
    global INSECURE
    parser = argparse.ArgumentParser(description="Messaging server")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--insecure", action="store_true", help="weaken security (Part 2)")
    args = parser.parse_args()
    INSECURE = args.insecure

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd = setup_server_security(httpd, args.host)
    print(f"[server] listening on {args.host}:{args.port}"
          + (" (INSECURE MODE)" if INSECURE else " (TLS)"), flush=True)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[server] shutting down")


if __name__ == "__main__":
    main()