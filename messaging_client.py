import inspect
import os

import secrets

def dprint(*args, **kwargs):
    # Get the caller's stack frame (1 step back from dprint)
    caller_frame = inspect.currentframe().f_back
    info = inspect.getframeinfo(caller_frame)
    filename = os.path.basename(info.filename)
    
    # Print the location prefix followed by your standard print arguments
    print(f"[{filename}:{info.lineno}]", *args, **kwargs)






import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import traceback

import requests

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


POLL_INTERVAL = 1.0
URL_SCHEME = "https"
SERVER_CERT_FILE = "server_cert.pem"



# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def b64e(data: bytes) -> str:
    """Bytes -> base64 text, for putting keys, signatures etc. into JSON."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    """Base64 text -> bytes. Raises ValueError on invalid input."""
    return base64.b64decode(text.encode("ascii"), validate=True)


def encode_fields(label: str, *fields) -> bytes:
    """Encode several values into one unambiguous byte string.

    Useful whenever you sign, hash or authenticate more than one value at
    once. Each field is length-prefixed, so ("ab", "c") and ("a", "bc")
    encode differently. The label lets you keep different uses apart.
    """
    out = bytearray()
    for item in (label, *fields):
        if isinstance(item, str):
            item = item.encode("utf-8")
        out += len(item).to_bytes(4, "big") + item
    return bytes(out)


class SecurityError(Exception):
    """Raise this whenever a security check fails."""


class ServerError(Exception):
    """Raised by _request when the server returns an error."""
     def __init__(self, status: int, message: str):
        super().__init__(f"server returned {status}: {message}")
        self.status = status




# ===========================================================================
# The client
# ===========================================================================


class MessagingClient:

    # ----------------------------------------------------------------------
    # PROVIDED - MAY MODIFY: set-up client and create self.state
    # ----------------------------------------------------------------------

    def __init__(self, host: str, port: int, state_path: str, name: str = None,
                 insecure: bool = False):
        """Set up a client object. You do not call this yourself. Instead, Python runs
        it automatically when main creates the client with
        MessagingClient(...). It is the entry point into your code.

        What it does:
        - Stores the connection details (self.server_url is built from
          URL_SCHEME).
        - Decides whether this is a new user or a returning one, by checking
          whether the state file already exists:
            * New user (no state file): creates a fresh self.state and calls
              your create_identity(name) to generate the user's keys and ID,
              then saves the state file.
            * Returning user (state file exists): loads the saved state from
              the file and calls your load_keys() to rebuild the key objects.
   
        self.state is a dictionary holding everything the client remembers
        between runs. It is saved to the state file as JSON by save_state, so
        store only JSON-friendly values in it (use b64e for bytes). self.lock
        guards self.state, because the background polling thread and the
        command loop both use it.
        """
        self.server_url = f"{URL_SCHEME}://{host}:{port}"
        self.state_path = state_path
        self.insecure = insecure
        self.lock = threading.RLock()
        self.http = requests.Session()

        if os.path.exists(state_path):
            with open(state_path) as f:
                self.state = json.load(f)
            self.load_keys()
        else:
            if not name:
                raise ValueError("--name is required the first time a state file is created")
            self.state = {"name": name, "contacts": {}}
            self.create_identity(name)
            self.save_state()

    @property
    def client_id(self) -> str:
        """Your own client ID, short for self.state["client_id"]. Because it is
        a @property, use it as self.client_id (no brackets)."""
        return self.state["client_id"]

    def public_info(self) -> dict:
        """Return the public information stored by your create_identity function, 
        to send to the server. This is whatever other users need to communicate securely
        with the client; it must contain only public values, never a private key."""
        return self.state["public_info"]

    def save_state(self) -> None:
        """Save self.state to the state file, so it survives a restart. Call
        this after changing anything in self.state that must be remembered,
        such as a newly agreed key. (It writes to a temporary file and renames,
        so a crash cannot leave the file half-written.)"""
        with self.lock:
            tmp = self.state_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self.state, f)
            os.replace(tmp, self.state_path)

    def _request(self, method: str, path: str, body: dict = None,
                 authenticated: bool = True) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else b""
        headers = {"Content-Type": "application/json"} if data else {}
        if authenticated:
            ah = self.auth_headers(method, path, data)
            if not isinstance(ah, dict):
                raise SecurityError(f"auth_headers returned {type(ah).__name__}, expected dict")
            headers.update(ah)
        resp = self.http.request(method, self.server_url + path,
                                 data=data or None, headers=headers,
                                 timeout=10, **self.server_options())
        try:
            reply = resp.json()
        except ValueError:
            reply = {"error": resp.text[:200]}
        if resp.status_code != 200:
            raise ServerError(resp.status_code, reply.get("error", "unknown error"))
        return reply

    # ------------------------------------------------------------------
    # Task 1 — keys
    # ------------------------------------------------------------------

    
    def create_identity(self, name: str) -> None:
        sign_priv = Ed25519PrivateKey.generate()
        agree_priv = X25519PrivateKey.generate()

        sign_priv_bytes = sign_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        agree_priv_bytes = agree_priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        sign_pub_bytes = sign_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        agree_pub_bytes = agree_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        self.state.update({
            "identity_sign_priv": b64e(sign_priv_bytes),
            "identity_agree_priv": b64e(agree_priv_bytes),
            "public_info": {
                "sign_pub": b64e(sign_pub_bytes),
                "agree_pub": b64e(agree_pub_bytes),
            },
            "peers": {},
            "keys": {},
        })

        # Task 2 — client_id is a hash of the public keys.
        digest = hashlib.sha256(
            encode_fields("client-id", sign_pub_bytes, agree_pub_bytes)
        ).digest()
        self.state["client_id"] = (
            base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        )

        self.load_keys()

    def load_keys(self) -> None:
        self.sign_priv = Ed25519PrivateKey.from_private_bytes(
            b64d(self.state["identity_sign_priv"])
        )
        self.agree_priv = X25519PrivateKey.from_private_bytes(
            b64d(self.state["identity_agree_priv"])
        )

    # ------------------------------------------------------------------
    # Task 7 — TLS pinning (client side)
    # ------------------------------------------------------------------


    def server_options(self) -> dict:
        if self.insecure:
            return {}
        return {"verify": SERVER_CERT_FILE}

    # ------------------------------------------------------------------
    # Task 5 — signed requests (client side)
    # ------------------------------------------------------------------

     def auth_headers(self, method: str, path: str, body: bytes) -> dict:
        if self.insecure:
            # Insecure: only claim identity, no proof (enables Attack A/E demos).
            return {"X-Client-Id": self.client_id}

        ts = str(int(time.time()))
        nonce = os.urandom(16)
        signed = encode_fields("auth-v1", method, path, ts, nonce, body)
        sig = self.sign_priv.sign(signed)

        return {
            "X-Client-Id": self.client_id,
            "X-Timestamp": ts,
            "X-Nonce": b64e(nonce),
            "X-Signature": b64e(sig),
        }

    # ----------------------------------------------------------------------
    # Registration
    # ----------------------------------------------------------------------

    def connect(self) -> None:
        """Run once when the client starts. Registers this user with the
        server so others can find them. (Called for you by main.)"""
        self.register()
        self.authenticate()

    def register(self) -> None:
        """Send this user's ID, name and public information to the server, so
        it can be stored in the directory and looked up by others.

        This runs on normal restarts as well as the first start. Sending the
        same registration again is harmless: the server sees it already has
        these details and accepts it. (This also means the user is re-added
        automatically if the server itself has restarted.) Sent with
        authenticated=False, because the server cannot authenticate a user it
        has not registered yet. You should not need to change this."""

        self._request("POST", "/register", {
            "client_id": self.state["client_id"],
            "name": self.state["name"],
            "public_info": self.public_info(),
        }, authenticated=False)

    def authenticate(self) -> None:
        """Optional extra step after registering, if your design needs one
        (for example, a separate login before making other requests). Does
        nothing by default, and most designs do not need it."""


    # ----------------------------------------------------------------------
    # TODO: Talk to other users, in functions verify_contact_keys, agree_key,
    # send_message, handle_envelope and unprotect_message.
    # This is necessary to complete protocol flow steps 4, 5 and 6.
    #
    # When you first message a peer, you:
    #    - obtain their ID out-of-band 
    #    - look them up via the server 
    #    - verify their keys (verify_contact_keys) 
    #    - agree a shared key with them (agree_key)
    
    # You protect and send messages with the shared key (send_message)
    
    # Incoming envelopes arrive through the polling loop:
    #    - handle_envelope decides what each one is
    #    - unprotect_message recovers the text of a message
    
    # Store agreed keys in self.state so they survive a restart. 
    # You may add helper functions in this section.
    # ----------------------------------------------------------------------


    def verify_contact_keys(self, peer_id: str, record: dict) -> dict:
        info = record.get("public_info") or {}
        try:
            sign_pub = b64d(info["sign_pub"])
            agree_pub = b64d(info["agree_pub"])
        except (KeyError, TypeError, ValueError, AttributeError):
            raise SecurityError("peer record missing/invalid public keys")

        if not self.insecure:
            digest = hashlib.sha256(
                encode_fields("client-id", sign_pub, agree_pub)
            ).digest()
            expected = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
            if expected != peer_id:
                raise SecurityError("public keys do not match peer ID")

        return info

    # ------------------------------------------------------------------
    # Task 3 — key agreement
    # ------------------------------------------------------------------

    def agree_key(self, peer_id: str, peer_info: dict) -> bytes:
        try:
            peer_pub = X25519PublicKey.from_public_bytes(
                b64d(peer_info["agree_pub"])
            )
        except (KeyError, ValueError):
            raise SecurityError("invalid peer agree_pub")

        shared = self.agree_priv.exchange(peer_pub)

        # Bind both IDs into the KDF. Sort so both peers derive identically
        # regardless of who calls this first.
        info = encode_fields("msg-key-v1", *sorted([self.client_id, peer_id]))
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)

        self.state["keys"][peer_id] = b64e(key)
        self.save_state()
        return key

    def send_message(self, peer_id: str, text: str) -> None:
        if peer_id not in self.state["keys"]:
            record = self._request("GET", f"/lookup/{peer_id}")
            peer_info = self.verify_contact_keys(peer_id, record)
            self.agree_key(peer_id, peer_info)

        if self.insecure:
            # Plaintext — enables Attack C demo.
            env = {"from": self.client_id, "to": peer_id, "text": text}
        else:
            key = b64d(self.state["keys"][peer_id])
            nonce = os.urandom(12)
            aad = encode_fields("msg-v1", self.client_id, peer_id)
            ct = AESGCM(key).encrypt(nonce, text.encode("utf-8"), aad)
            env = {
                "from": self.client_id,
                "to": peer_id,
                "nonce": b64e(nonce),
                "ciphertext": b64e(ct),
            }

        self._request("POST", "/send", env)

    # ------------------------------------------------------------------
    # Task 4 — receive / decrypt
    # ------------------------------------------------------------------


     def handle_envelope(self, envelope: dict):
        if envelope.get("to") != self.client_id:
            raise SecurityError(f"envelope to {envelope.get('to')!r} is not for me")

        # Lazy key agreement: if we don't have a shared key with the sender
        # yet (e.g. this is the first message in the conversation and we've
        # never sent to them), derive it now via the same static-static
        # X25519 + HKDF exchange.
        if not self.insecure:
            sender = envelope.get("from")
            if sender and sender not in self.state["keys"]:
                record = self._request("GET", f"/lookup/{sender}")
                peer_info = self.verify_contact_keys(sender, record)
                self.agree_key(sender, peer_info)

        return self.unprotect_message(envelope)

   def unprotect_message(self, envelope: dict) -> str:
        if self.insecure:
            return envelope.get("text", "<missing>")

        sender = envelope.get("from")
        key_b64 = self.state["keys"].get(sender)
        if not key_b64:
            raise SecurityError(f"no shared key with {sender}")

        try:
            nonce = b64d(envelope["nonce"])
            ct = b64d(envelope["ciphertext"])
        except (KeyError, ValueError):
            raise SecurityError("malformed encrypted envelope")

        aad = encode_fields("msg-v1", sender, self.client_id)
        try:
            pt = AESGCM(b64d(key_b64)).decrypt(nonce, ct, aad)
        except Exception:
            raise SecurityError("decryption / authentication failed")

        return pt.decode("utf-8")

    # ----------------------------------------------------------------------
    # Polling (provided)
    # ----------------------------------------------------------------------

    def poll_once(self) -> list:
        """Check the server once for new messages and hand each to your
        handle_envelope. You should not need to change this.

        What your handle_envelope returns decides what happens:
          - a string -> shown to the user as a message
          - None     -> nothing shown (e.g. a key-setup envelope you handled)
          - raises SecurityError -> shown as "rejected"

        Runs in the background about once a second, so messages appear without
        the user doing anything. It holds self.lock while calling your code, so
        you do not need to lock inside handle_envelope."""
        events = []
        for envelope in self._request("GET", "/receive")["envelopes"]:
            sender = str(envelope.get("from", "?"))
            try:
                with self.lock:
                    text = self.handle_envelope(envelope)
                if text is not None:
                    events.append({"kind": "message", "from": sender, "text": text})
            except (SecurityError, ServerError, KeyError, ValueError, TypeError) as e:
                events.append({"kind": "rejected", "from": sender, "detail": f"{type(e).__name__}: {e}"})
        return events


# ===========================================================================
# PROVIDED - DO NOT MODIFY: user interface
# This is the command-line interface: how the user types commands and how
# messages are shown. It is provided so you can focus on the security parts.
# The functionality test script reads the exact output of the ui_ functions
# below, so do not change them. You may CALL ui_info and ui_error from your
# own code to show the user a note or an error.
# ===========================================================================


def ui_identity(client_id: str) -> None:
    """Print the user's own client ID (shown at start-up and by /whoami)."""
    print(f"Your client ID: {client_id}", flush=True)


def ui_message(sender_id: str, text: str) -> None:
    """Print a message received from another user."""
    print(f"\n[from {sender_id}] {text}", flush=True)


def ui_rejected(sender_id: str, detail: str) -> None:
    """Print an envelope that failed a security check (shown as rejected)."""
    print(f"\n[rejected from {sender_id}] {detail}", flush=True)


def ui_info(text: str) -> None:
    """Show the user an informational note. You may call this from your code."""
    print(f"* {text}", flush=True)


def ui_error(text: str) -> None:
    """Show the user an error. You may call this from your code."""
    print(f"! {text}", flush=True)


HELP = """Commands:
  /whoami                 show your client ID (share it out of band)
  /add <alias> <ID>       save a contact under a short name
  /contacts               list contacts
  /msg <alias|ID> <text>  send a message
  /help                   show this help
  /quit                   exit"""


def poll_forever(client: MessagingClient, stop: threading.Event) -> None:
    """Background thread: checks for new messages about once a second and
    displays them, so messages appear without the user doing anything. This
    calls your poll_once. Runs until the client quits."""
    while not stop.is_set():
        try:
            for event in client.poll_once():
                if event["kind"] == "message":
                    ui_message(event["from"], event["text"])
                else:
                    ui_rejected(event["from"], event["detail"])
        except Exception as e:
            traceback.print_exc()
            ui_error(f"polling failed: {e}")
        stop.wait(POLL_INTERVAL)


def resolve(client: MessagingClient, target: str) -> str:
    """Turn a contact alias (from /add) into a client ID. If target is not a
    saved alias, it is assumed to already be a client ID."""
    with client.lock:
        return client.state["contacts"].get(target, target)


def main():
    """Start the client and run the command loop: set up the client, start the
    background message checker, then read and act on the user's commands until
    they quit. Provided; you should not need to change it."""

    parser = argparse.ArgumentParser(description="Messaging client")
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--state", required=True, help="file holding this user's state")
    parser.add_argument("--name", help="username (required for a new state file)")
    parser.add_argument("--insecure", action="store_true", help="weaken security (Part 2)")
    args = parser.parse_args()

    try:
        client = MessagingClient(args.host, args.port, args.state, args.name, args.insecure)
        client.connect()
    except Exception as e:
        traceback.print_exc()
        ui_error(f"could not start: {e}")
        sys.exit(1)

    ui_identity(client.client_id)
    print(HELP, flush=True)

    stop = threading.Event()
    threading.Thread(target=poll_forever, args=(client, stop), daemon=True).start()

    try:
        while True:
            line = input("> ").strip()
            if not line:
                continue
            cmd, _, rest = line.partition(" ")
            try:
                if cmd == "/quit":
                    break
                elif cmd == "/help":
                    print(HELP)
                elif cmd == "/whoami":
                    ui_identity(client.client_id)
                elif cmd == "/add":
                    alias, _, cid = rest.strip().partition(" ")
                    if not alias or not cid.strip():
                        ui_error("usage: /add <alias> <ID>")
                        continue
                    with client.lock:
                        client.state["contacts"][alias] = cid.strip()
                        client.save_state()
                    ui_info(f"added {alias}")
                elif cmd == "/contacts":
                    with client.lock:
                        for alias, cid in client.state["contacts"].items():
                            print(f"  {alias}: {cid}")
                elif cmd == "/msg":
                    target, _, text = rest.strip().partition(" ")
                    if not text:
                        ui_error("usage: /msg <alias|ID> <text>")
                        continue
                    client.send_message(resolve(client, target), text)
                else:
                    ui_error("unknown command, type /help")
            except Exception as e:
                ui_error(f"{type(e).__name__}: {e}")
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop.set()


if __name__ == "__main__":
    main()