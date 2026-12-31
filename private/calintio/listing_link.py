"""Directory consent for the existing pairing. No key material, jobs or peer URLs here."""
import os
from pathlib import Path
import subprocess
import tempfile

from premium import HERE, digest, encode, parse, require
from free_protocol import now, exact, number


def native(intro, key, *, identity=None, signature=None, source="private", feed=None):
    # Only the signed, typed introduction is delegated to the native identity.
    # The journal is never copied, and is not opened by customer verification.
    cli = Path(os.environ.get("AILEE_PAIR_VERIFIER", HERE.parent / "bin/ailee-verify"))
    require(cli.is_absolute() and cli.is_file(), "Open the matching Connected kit.")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp).resolve() / "intro.json"
        path.write_bytes(encode(intro))
        cmd = [cli, "service", "pair-listing", "--provider", digest(key), "--introduction", path]
        env = {}
        if identity is not None:
            require(identity.is_absolute(), "Choose the full identity folder.")
            env["AILEE_HOME"] = str(identity)
            cmd.append("--sign")
        else:
            require(isinstance(signature, str) and len(signature) == 128, "Missing provider signature.")
            cmd += ["--signature", signature]
            if source == "published":
                cmd.append("--published")
            elif source == "saved":
                cmd += ["--feed", feed]
            else:
                require(source == "private", "Unknown directory source.")
        result = subprocess.run(cmd, capture_output=True, env=env, cwd=temp, timeout=45)
        require(result.returncode == 0, "Cannot confirm the signed free listing. Check the key, route, expiry, identity and selected directory source. No fallback.")
        return parse(result.stdout)


def select_operator(path, identity, confirm):
    path, identity = Path(path).expanduser(), Path(identity).expanduser()
    require(path.is_file() and not path.is_symlink() and identity.is_absolute(), "Select your listing and original signing folder.")
    with path.open("rb") as f:
        raw = f.read(16385)
    require(len(raw) <= 16384, "Listing too large.")
    listing = parse(raw)
    body = listing["body"]
    key = digest(body["issuer_key"])
    entry = body["listing"]["entry"]
    require(body["listing"]["kind"] == "provider" and entry["opt_in"] is True
            and entry["offers"] and all(o["quote_sat"] == 0 for o in entry["offers"]),
            "Choose a free provider listing. Use dashboard 7 then 1.")
    expires = number(entry["expires_at"], 2**53 - 1, now()+65)
    print("Listing key", key, "\nSigning folder", ascii(str(identity)))
    print("Required fee 0 sat ·", ascii(body["network"]), "· expires", expires, "(Unix)")
    print("Services", ascii([o["driver"] for o in entry["offers"]]))
    print("Sign one private introduction with this identity. The listing and public session keys will be visible on the approved route. No upload or work approval.")
    require(confirm() is True, "Listing not linked. No case opened.")
    return dict(listing=listing, identity=identity)


def select_customer(provider, published=False, feed=None):
    require(not (published and feed), "Choose one directory source.")
    if provider is None:
        require(not published and not feed, "Supply an independently verified provider key.")
        return None
    source = "published" if published else "saved" if feed else "private"
    return dict(provider=digest(provider), source=source, feed=str(Path(feed).absolute()) if feed else None)


def bind(intro, selection):
    listing = selection["listing"]
    key = listing["body"]["issuer_key"]
    data = dict(intro, listing=listing)
    signed = native(data, key, identity=selection["identity"])
    return dict(data, endorsement=signed["signature"])


def verify(intro, selection):
    exact(intro, "profile session operator until listing endorsement")
    data = {k: v for k, v in intro.items() if k != "endorsement"}
    checked = native(data, selection["provider"], signature=intro["endorsement"],
                     source=selection["source"], feed=selection["feed"])
    require(checked["work_authorized"] is False and checked["fee_sat"] == 0, "Not a free listing.")
    print("Verified provider", checked["provider"], "·", checked["source"], flush=True)
    return checked
