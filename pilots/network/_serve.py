"""Internal 48B child. Keep the lifetime lock in the listener process itself."""

import hashlib
import json
import os
import runpy
import select
import stat
import sys
import threading
import time


def digest(path):
    fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 8192):
            raise ValueError("invalid control file")
        return hashlib.sha256(stream.read(8193)).hexdigest()


def owned_directory(path, expected):
    info = os.lstat(path)
    return (stat.S_ISDIR(info.st_mode) and os.path.samestat(info, expected)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)


def supervise(lease, config, nonce):
    # Before transfer, EOF (including parent death) cancels even a partial start.
    try:
        directory = os.getcwd()
        owner = os.stat(".")
        marker = hashlib.sha256(b"ailee-local-lease/1\n").hexdigest()
        if not select.select([0], [], [], 12)[0]:
            return
        expected = os.read(0, 65).decode("ascii")
        first = True
        while (len(expected) == 64 and owned_directory(directory, owner)
               and owned_directory("run", os.fstat(lease)) and digest("run/managed") == marker
               and digest("config.json") == config and digest("run/server.pid.json") == expected):
            if first:
                print(json.dumps({"managed": nonce, "pid": os.getpid()}), flush=True)
                first = False
            time.sleep(0.05)
    finally:
        # Stop without a PID lookup or a grandchild surviving its supervisor.
        os._exit(0)


if __name__ == "__main__":
    lease, config, nonce, source, deps = sys.argv[1:6]
    sys.path.insert(0, source)
    sys.path.append(deps)
    sys.argv = sys.argv[6:]
    threading.Thread(target=supervise, args=(int(lease), config, nonce), daemon=True).start()
    runpy.run_path(sys.argv[0], run_name="__main__")
