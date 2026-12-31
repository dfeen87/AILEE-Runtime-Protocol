"""One-shot local Calintio choice. No evidence, file paths, commands or URLs accepted."""
from contextlib import ExitStack
import secrets
import threading
import webbrowser

from control_center import DrainingServer
from free import FreeHandler, serve
from free_protocol import exact, number
from premium import HERE, digest, parse, require


class Start(FreeHandler):
    def do_GET(self):
        if not self.valid():
            return self.reply(b"{}", 403)
        assets = {"/": ("connected.html", "text/html; charset=utf-8"),
                  "/connected.js": ("connected.js", "text/javascript"),
                  "/free.css": ("free.css", "text/css")}
        if self.path == "/favicon.ico":
            return self.reply(b"", 204)
        if self.path not in assets:
            return self.reply(b"{}", 404)
        name, mime = assets[self.path]
        data = (HERE / "ui" / name).read_bytes()
        if name == "connected.html":
            data = data.replace(b'data-mode="guide"', b'data-mode="local"')
            data = data.replace(b'value="8787"', b'value="%d"' % self.server.port)
        self.reply(data, mime=mime)

    def do_POST(self):
        s = self.server
        if not (self.path == "/connect" and self.authorized()
                and self.headers.get("Origin") == "http://" + s.authority
                and self.headers.get("Content-Type") == "application/json"
                and "Transfer-Encoding" not in self.headers):
            return self.reply(b"{}", 403)
        try:
            size = number(int(self.headers["Content-Length"]), 512)
            data = self.rfile.read(size)
            require(len(data) == size, "Incomplete selection.")
            choice = parse(data)
            exact(choice, "port provider mode consent")
            mode = choice["mode"]
            require(mode in ("private", "published", "unlisted") and choice["consent"] is True,
                    "Select the approved route.")
            port = number(choice["port"], 65535, 1024)
            provider = choice["provider"]
            if mode != "unlisted":
                digest(provider)
            else:
                require(provider is None, "Unexpected provider.")
            with s.guard:
                require(s.selection is None, "Selection already used.")
                s.selection = (port, provider, mode == "published")
                s.ready.set()
        except (ValueError, TypeError, KeyError):
            return self.reply(b"{}", 400)
        self.reply(b'{"selected":true}')


def select(port, opener=webbrowser.open_new_tab):
    with ExitStack() as stack:
        server = DrainingServer(("127.0.0.1", 0), Start)
        server.authority = f"127.0.0.1:{server.server_port}"
        server.token = secrets.token_hex(32)
        server.port, server.selection = number(port, 65535, 1024), None
        server.guard, server.ready = threading.Lock(), threading.Event()
        serve(stack, server)
        print("Choose the agreed private route in Calintio. Then return to this terminal.", flush=True)
        require(opener("http://" + server.authority + "/#" + server.token), "No browser. Use pilot customer from the kit.")
        require(server.ready.wait(600), "Selection expired. No case opened.")
        return server.selection
