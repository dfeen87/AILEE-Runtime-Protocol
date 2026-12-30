"""Thin read-only adapter invoking the authoritative Rust `render-report` core.
No template logic or verdict prose lives in Python."""

import json
import subprocess
import tempfile
from pathlib import Path

from premium import BIN, encode, parse, require

FORMATS = ("json", "text", "html", "markdown")
REDACTIONS = ("shareable-redacted", "full-local")
POLICIES = ("standard", "prefix-only", "require-equal-bodies")
MODES = ("locally-replayed", "derived-from-saved-report", "archived-specimen")
LIFECYCLES = ("declined", "refused", "cancelled", "expired", "interrupted", "indeterminate", "failed")
MAX_OUT = 512 * 1024


def _run_render(args, *, stdin_bytes=None, binary=BIN):
    with tempfile.TemporaryDirectory() as td:
        r = subprocess.run(
            [str(binary), "render-report", *map(str, args)],
            input=stdin_bytes,
            capture_output=True,
            timeout=15,
            cwd=td,
            env={"HOME": td, "LANG": "C", "PATH": ""},
        )
    require(
        r.returncode == 0 and 0 < len(r.stdout) <= MAX_OUT,
        (r.stderr[:240].decode(errors="replace").strip() or "Report rendering refused"),
    )
    return r.stdout


def _common_args(
    driver,
    *,
    fmt="json",
    redaction="shareable-redacted",
    evaluation_policy="standard",
    execution_mode="derived-from-saved-report",
    include_url_paths=False,
    include_io_values=False,
    manifest_sha256=None,
    request_pin=None,
    receipt_format=None,
    declared_input_bytes=None,
    native_exit_code=None,
):
    require(fmt in FORMATS, "Unsupported report format")
    require(redaction == "full-local" or not (include_url_paths or include_io_values), "Explicit local export required")
    require(redaction in REDACTIONS, "Unsupported redaction profile")
    require(evaluation_policy in POLICIES, "Unsupported evaluation policy")
    require(execution_mode in MODES, "Unsupported execution mode")
    args = [
        "--driver",
        driver,
        "--format",
        fmt,
        "--redaction",
        redaction,
        "--evaluation-policy",
        evaluation_policy,
        "--execution-mode",
        execution_mode,
    ]
    if include_url_paths:
        args.append("--include-url-paths")
    if include_io_values:
        args.append("--include-io-values")
    if manifest_sha256 is not None:
        args += ["--manifest-sha256", manifest_sha256]
    if request_pin is not None:
        args += ["--request-pin", request_pin]
    if receipt_format is not None:
        args += ["--receipt-format", receipt_format]
    if declared_input_bytes is not None:
        args += ["--declared-input-bytes", int(declared_input_bytes)]
    if native_exit_code is not None:
        args += ["--native-exit-code", int(native_exit_code)]
    return args


def render_native(driver, native_report, *, expected_commitment=None, binary=BIN, **opts):
    fmt = opts.get("fmt", "json")
    args = _common_args(driver, **opts) + ["--native-report", "-"]
    if expected_commitment is not None:
        args += ["--expected-report-commitment", expected_commitment]
    raw = _run_render(args, stdin_bytes=encode(native_report), binary=binary)
    return parse(raw) if fmt == "json" else raw


def render_lifecycle(driver, stage, *, binary=BIN, **opts):
    require(stage in LIFECYCLES, "Unsupported lifecycle stage")
    fmt = opts.get("fmt", "json")
    args = _common_args(driver, **opts) + ["--lifecycle", stage]
    raw = _run_render(args, stdin_bytes=b"", binary=binary)
    return parse(raw) if fmt == "json" else raw


def render_refusal(driver, error_code, *, binary=BIN, **opts):
    fmt = opts.get("fmt", "json")
    args = _common_args(driver, **opts) + ["--error-code", error_code]
    raw = _run_render(args, stdin_bytes=b"", binary=binary)
    return parse(raw) if fmt == "json" else raw


def report_mime(fmt):
    return {
        "json": "application/json; charset=utf-8",
        "text": "text/plain; charset=utf-8",
        "markdown": "text/markdown; charset=utf-8",
        "html": "text/html; charset=utf-8",
    }[fmt]


def report_csp(fmt, raw):
    if fmt == "html":
        import hashlib, re
        m = re.search(rb"<style>(.*?)</style>", raw, re.DOTALL)
        if m:
            import base64
            h = base64.b64encode(hashlib.sha256(m.group(1)).digest()).decode()
            return (
                f"default-src 'none'; style-src 'sha256-{h}'; img-src 'none'; "
                "script-src 'none'; connect-src 'none'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'none'; object-src 'none'"
            )
    return "default-src 'none'; script-src 'none'; img-src 'none'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"


def report_ext(fmt):
    return {"json": ".report.json", "text": ".report.txt", "markdown": ".report.md", "html": ".report.html"}[fmt]

def as_bytes(out, fmt):
    if fmt != "json":
        return out
    return (json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode()


def display(fn, *args, **opts):
    """Optional display only. Never affect protocol decisions or receipt access."""
    try:
        return fn(*args, **opts)
    except Exception:
        return None


def order_report(case, **opts):
    """Recheck the signed order, retained pin, original inputs and exact result on each export."""
    from premium import EX
    from free_protocol import collect, verify_native_full
    from local_cases import identity_intact
    s = case.s
    require(s["role"] == "buyer" and s.get("report") and identity_intact(case), "Case unavailable")
    result = case.native(*EX, "verify", "delivery.json", *case.delivery[2:])
    require(result["recipient_replay_verified"] and result["predicate"] == s["required_true"]
            and result["evidence_sha256"] == s["evidence_sha256"] and result["report"] == s["report"],
            "Saved result differs from replay")
    packet = case.read("delivery.json")
    manifest = packet["order"]["manifest"]
    require(packet["pin"] == s["pin"] and manifest["driver"] == s["driver"], "Order changed")
    files, size = collect(case.root / "evidence", manifest)
    commitment, native = verify_native_full(dict(manifest=manifest, bytes=size), files)
    require(commitment == result["report"], "Native replay differs")
    return render_native(s["driver"], native, expected_commitment=commitment,
        execution_mode="locally-replayed", receipt_format="ailee-work-order/1", request_pin=s["pin"],
        manifest_sha256=s["evidence_sha256"], declared_input_bytes=size, native_exit_code=0, **opts)
