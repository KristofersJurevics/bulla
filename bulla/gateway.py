"""Phase 3: local HTTP gateway in front of the firewall (stdlib http.server).

  POST /v1/chat/completions   OpenAI-compatible; tokenize in, scan out, reveal only if allowed
  POST /v1/redact             {"text": "..."} or {"texts": [...]} -> tokenized text, entity types
  POST /v1/tool-call          {"tool": name, "arguments": {...}} -> MCP-style guard
  GET  /healthz

Every POST is signed by the caller with its KAUTILYA API key:

  X-Bulla-Caller, X-Bulla-Purpose, X-Bulla-Detokenize (0/1), X-Bulla-Ts, X-Bulla-Nonce,
  X-Bulla-Signature = HMAC-SHA256(key, domain | method | path | caller | purpose |
                                  detokenize | ts | nonce | SHA-256(body))

The purpose and the detokenize flag are inside the signature, so neither a
proxy nor anything the model writes can change them. Requests are handled one
at a time under a lock: the ledger has a single writer.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .firewall import Firewall, FirewallError

HTTP_DOMAIN = b"bulla/gateway/http/v1\n"
MAX_BODY = 1 << 20
WINDOW_S = 120


def _canon(method, path, caller, purpose, detok, ts, nonce, body: bytes) -> bytes:
    return HTTP_DOMAIN + "\n".join([method, path, caller, purpose, detok, str(ts), nonce,
                                    hashlib.sha256(body).hexdigest()]).encode()


def sign_http(caller: str, key: bytes, method: str, path: str, body: bytes, purpose: str,
              detokenize: bool = False, ts: int | None = None, nonce: str | None = None) -> dict:
    ts = int(time.time()) if ts is None else int(ts)
    nonce = nonce or secrets.token_hex(16)
    d = "1" if detokenize else "0"
    sig = hmac.new(bytes(key), _canon(method, path, caller, purpose, d, ts, nonce, body), hashlib.sha256).hexdigest()
    return {"X-Bulla-Caller": caller, "X-Bulla-Purpose": purpose, "X-Bulla-Detokenize": d,
            "X-Bulla-Ts": str(ts), "X-Bulla-Nonce": nonce, "X-Bulla-Signature": sig,
            "Content-Type": "application/json"}


class Gateway:
    def __init__(self, fw: Firewall, clock=time.time):
        self.fw = fw
        self.clock = clock
        self.lock = threading.Lock()
        self.nonces: dict[tuple[str, str], int] = {}

    def authenticate(self, method: str, path: str, headers, body: bytes) -> tuple[str, str, bool]:
        h = {k.lower(): v for k, v in headers.items()}
        try:
            caller, purpose, d = h["x-bulla-caller"], h["x-bulla-purpose"], h.get("x-bulla-detokenize", "0")
            ts, nonce, sig = int(h["x-bulla-ts"]), h["x-bulla-nonce"], h["x-bulla-signature"]
        except (KeyError, ValueError):
            raise PermissionError("missing or malformed X-Bulla-* headers") from None
        c = self.fw.b.keyring.caller(caller)
        if c is None or d not in ("0", "1") or len(nonce) < 16:
            raise PermissionError("unknown caller or bad header values")
        expect = hmac.new(bytes(c["key"]), _canon(method, path, caller, purpose, d, ts, nonce, body),
                          hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, sig):
            raise PermissionError("bad signature")
        now = self.clock()
        if abs(now - ts) > WINDOW_S:
            raise PermissionError("stale request")
        if (caller, nonce) in self.nonces:
            raise PermissionError("replayed nonce")
        self.nonces[(caller, nonce)] = ts
        if len(self.nonces) > 10000:
            self.nonces = {k: v for k, v in self.nonces.items() if abs(now - v) <= WINDOW_S}
        return caller, purpose, d == "1"

    def handle(self, method: str, path: str, headers, body: bytes) -> tuple[int, dict]:
        if method == "GET" and path == "/healthz":
            return 200, {"ok": True, "upstream": getattr(self.fw.upstream, "name", None)}
        if method != "POST" or path not in ("/v1/chat/completions", "/v1/redact", "/v1/tool-call"):
            return 404, {"error": {"message": "not found"}}
        if len(body) > MAX_BODY:
            return 413, {"error": {"message": "body too large"}}
        with self.lock:
            try:
                caller, purpose, detok = self.authenticate(method, path, headers, body)
            except PermissionError as exc:
                return 401, {"error": {"message": str(exc), "type": "auth"}}
            try:
                req = json.loads(body or b"{}")
            except ValueError:
                return 400, {"error": {"message": "body is not JSON"}}
            try:
                if path == "/v1/chat/completions":
                    return 200, self.fw.chat(caller, purpose, req, detokenize=detok)
                tenant = self.fw.tenant_of(caller)
                if path == "/v1/redact":
                    texts = req.get("texts") if "texts" in req else [req.get("text", "")]
                    if not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
                        return 400, {"error": {"message": "text must be a string, texts a list of strings"}}
                    cache: dict = {}
                    res = [self.fw.redact(t, tenant, "redact-api", cache) for t in texts]
                    ents = [{"type": e["type"], "surface": e["surface"]} for r in res for e in r.entities]
                    self.fw.b.ledger.append("firewall", path="redact", tenant=tenant, caller=caller,
                                            purpose=purpose, entities=len(ents), outcome="ok")
                    out = {"entities": ents}
                    if "texts" in req:
                        out["texts"] = [r.text for r in res]
                    else:
                        out["text"] = res[0].text
                    return 200, out
                tool = req.get("tool")
                if not isinstance(tool, str) or "arguments" not in req:
                    return 400, {"error": {"message": "need tool and arguments"}}
                out = self.fw.tool_call(caller, purpose, tool, req["arguments"])
                return (200 if out["allowed"] else 403), out
            except FirewallError as exc:
                return 400, {"error": {"message": str(exc)}}


def make_server(gw: Gateway, host: str = "127.0.0.1", port: int = 8088) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "bulla-gateway"
        sys_version = ""

        def _go(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                code, out = 413, {"error": {"message": "body too large"}}
            else:
                body = self.rfile.read(n) if n else b""
                code, out = gw.handle(self.command, self.path, dict(self.headers), body)
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _go

        def log_message(self, fmt, *args):  # quiet; the ledger is the log
            pass

    return ThreadingHTTPServer((host, port), Handler)
