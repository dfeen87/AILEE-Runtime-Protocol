"""Local qualification commands. No network or production keys."""

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from .producer import initialize, issue, submit
from .profile import PilotError, canonical, require


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pilots.execution_history", description=__doc__, allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--qualification", action="store_true", required=True)
    common.add_argument("--state", type=Path, required=True)
    common.add_argument("--history-id", required=True, help="32 lowercase hex digits")
    commands.add_parser("init", parents=[common], allow_abbrev=False)
    cmd = commands.add_parser("run", parents=[common], allow_abbrev=False)
    cmd.add_argument("--nonce", required=True, help="32 lowercase hex digits")
    cmd.add_argument("--input-hex", required=True, help="two little-endian i32s as 16 lowercase hex digits")
    cmd.add_argument("--out", type=Path, required=True, help="new CBOR file, never overwritten")
    args = parser.parse_args()
    try:
        if args.command == "init":
            initialize(args.state, args.history_id, qualification=args.qualification)
            print(json.dumps({"mode": "qualification", "initialized": True}))
            return 0

        require(re.fullmatch("[0-9a-f]{16}", args.input_hex) is not None, "INVALID_INPUT")
        require(not args.out.exists() and not args.out.is_symlink(), "OUTPUT_EXISTS")
        grant = issue(args.history_id, args.nonce, bytes.fromhex(args.input_hex), qualification=args.qualification)
        bundle = submit(args.state, args.history_id, grant, qualification=args.qualification)
        with args.out.open("xb") as stream:
            stream.write(bundle)
        history = canonical(bundle)
        print(
            json.dumps(
                {
                    "mode": "qualification",
                    "reported_output_hex": history["events"][-1]["receipt"]["output"].hex(),
                    "count": len(history["events"]),
                    "head": history["head"].hex(),
                    "execution_verified": False,
                    "operational_authority": False,
                }
            )
        )
        return 0
    except PilotError as exc:
        code = str(exc)
    except FileNotFoundError:
        code = "MISSING_PATH"
    except FileExistsError:
        code = "ALREADY_EXISTS"
    except (OSError, ValueError, sqlite3.Error):
        code = "INVALID_STATE_OR_IO"
    print(json.dumps({"error": code, "execution_verified": False}), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
