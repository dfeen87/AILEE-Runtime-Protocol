"""Loopback private case viewer. No wallet interface or public write endpoint."""

import argparse
import base64
import fcntl
import os
import secrets
import subprocess
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from premium import BIN, DRIVERS, HERE, Case, active, choices, encode, init, parse, require


def view(case):
    s = case.s.copy()
    s.update(actions=choices(s))
    if s["stage"] == "signed" and case.recovered()["observe_only"]:
        s.update(actions=["recover"], payment="Submission recorded · observe only")
    if s["stage"] == "confirmed":
        try:
            s["current"] = active() == s["confirmed_tip"]
        except Exception:
            s["current"] = False
        if not s["current"]:
            s.update(payment="Historical receipt · recheck your chain", exports=[], settled_sat=0)
    if (
        s.get("report")
        and s["role"] == "buyer"
        and (case.root / "verified-result.zip").exists()
        and "verified-result.zip" not in s["exports"]
    ):
        s["exports"] = [*s["exports"], "verified-result.zip"]
    return s


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(12)

    def reply(self, body, status=200, mime="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def valid(self):
        return self.headers.get("Host") == self.server.authority

    def authorized(self):
        return self.valid() and secrets.compare_digest(self.headers.get("X-Case", ""), self.server.token)

    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        pages = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/app.js": ("app.js", "text/javascript"),
            "/app.css": ("app.css", "text/css"),
        }
        if self.path in pages:
            name, mime = pages[self.path]
            return self.reply((HERE / "ui" / name).read_bytes(), mime=mime)
        if self.path == "/favicon.ico":
            return self.reply(b"", 204)
        if not self.authorized():
            return self.reply(b"{}", 403)
        state = view(Case(self.server.root))
        if self.path == "/state":
            return self.reply(encode(state))
        for n in state["exports"]:
            if self.path == "/" + n:
                return self.reply((self.server.root / n).read_bytes(), mime="application/zip")
        self.reply(b"{}", 404)

    def do_POST(self):
        if not (
            self.path == "/decision"
            and self.authorized()
            and self.headers.get("Origin") == "http://" + self.server.authority
            and self.headers.get("Content-Type") == "application/json"
        ):
            return self.reply(b"{}", 403)
        try:
            size = int(self.headers["Content-Length"])
            require(0 < size <= 6000000 and "Transfer-Encoding" not in self.headers, "Invalid length")
            data = parse(self.rfile.read(size))
            if "file" in data:
                data["file"] = base64.b64decode(data["file"], validate=True)
            case = Case(self.server.root)
            require(data["action"] in view(case)["actions"], "Reload this case. Check the recorded decision.")
            case.apply(**data)
            response = view(Case(self.server.root))
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            IndexError,
            zipfile.BadZipFile,
            subprocess.SubprocessError,
            OSError,
            RuntimeError,
            RecursionError,
        ) as exc:
            message = (
                str(exc)[:300]
                if isinstance(exc, ValueError)
                else "Check the selected file, local node and case. Reload before continuing."
            )
            return self.reply(encode({"error": message}), 400)
        self.reply(encode(response))


def make_server(root):
    require(root.stat().st_mode & 0o077 == 0 and root.stat().st_uid == os.getuid(), "Private case directory required")
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.authority = "127.0.0.1:" + str(server.server_port)
    server.token = secrets.token_hex(32)
    server.root = root
    server.lock = (root / "lock").open("a")
    fcntl.flock(server.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    server.url = "http://" + server.authority + "/#" + server.token
    return server


if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("case", type=Path)
    ap.add_argument("--create", choices=["buyer", "operator"])
    ap.add_argument("--address")
    ap.add_argument("--sample", choices=DRIVERS)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--evidence", type=Path)
    ap.add_argument("--costs", type=Path)
    ap.add_argument("--open", action="store_true")
    a = ap.parse_args()
    root = a.case.resolve()
    require(
        subprocess.check_output([BIN, "--version"]).strip() == b"ailee-verify 2.5.0-rc.1",
        "Build the private 2.5.0-rc.1 verifier",
    )
    if a.create:
        m = None
        require(a.address, "A new case needs a public regtest address")
        if a.create == "buyer":
            if a.sample:
                require(not (a.manifest or a.evidence), "Supply a sample OR your files")
                m = parse((HERE / "catalog.json").read_bytes())[a.sample]["manifest"]
                a.evidence = HERE / "fixtures" / a.sample
            else:
                require(a.manifest and a.evidence, "Supply --manifest and --evidence")
                m = parse(a.manifest.read_bytes())
        init(root, a.create, a.address, m, a.evidence, a.costs)
    with make_server(root) as server:
        print("Local case only. Keep this link private.", server.url, flush=True)
        print("Existing unsigned intake", (HERE / "intake/index.html").as_uri() + "#directory-intake", flush=True)
        if a.open:
            webbrowser.open(server.url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
