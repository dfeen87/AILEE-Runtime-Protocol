"""Test-only loopback server with deliberate post-reservation faults."""
import os
import sys

if sys.argv[2] in ("crash", "lie"):
    from pilots.execution_history import producer
    from pilots.runtime_execution import journal
    if sys.argv[2] == "crash":
        def fault(*args):
            os._exit(73)
    else:
        def fault(*args):
            return "22.0.0", b"lies"
    producer._execute = fault
    journal._execute = fault

import uvicorn
uvicorn.run("api.main:app", host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
