"""Scheduling only. Every synchronization still passes through the paired endpoint."""
import time

BUSY = frozenset(("requested", "review", "accepted", "ready", "running", "released"))
ACTIVE_S = 0.4
IDLE_S = (0.48, 0.96, 1.92, 3.84, 4.0)
OFFLINE_S = (0.5, 1, 2, 4, 8, 12)


class Schedule:
    def __init__(self):
        self.marker = None
        self.quiet = self.failures = 0

    def delay(self, state, offline, end, current, *, local_relay=False):
        if current >= end:
            return None
        stage = state["stage"]
        deadline = end
        due = end
        if stage in BUSY and state["chain"]:
            due = state["chain"][1]["body"]["until"]
            # A released job may still receive a delivery signed before expiry.
            if due > current or stage != "released":
                deadline = min(deadline, due)
        marker = (state["revision"], state["received"], state["seq"], stage)
        if self.marker != marker or self.failures:
            self.quiet = 0
        self.marker = marker
        if offline:
            delay = OFFLINE_S[min(self.failures, len(OFFLINE_S)-1)]
            self.failures += 1
        else:
            self.failures = 0
            # PrivateStore wakes its co-located operator on every new incoming envelope.
            # Keep the four-second fallback and the earlier job deadline. No remote hints.
            if local_relay and stage in ("review", "accepted", "ready") and not state["outbox"]:
                delay = IDLE_S[-1]
            elif state["outbox"] or (stage in BUSY and (stage != "released" or due > current)):
                self.quiet = 0
                delay = ACTIVE_S
            else:
                delay = IDLE_S[min(self.quiet, len(IDLE_S)-1)]
                self.quiet += 1
        return min(delay, max(0.05, deadline-current))


def run(actor, stop):
    schedule = Schedule()
    previous = None
    while not stop.is_set():
        actor.wake.clear()
        with actor.mu:
            try:
                actor.sync()
            except Exception:
                # PairedState sets the visible error. Do not repeat a decision.
                pass
            try:
                state = actor.load()
                end = actor.cfg["until"]
                current = time.time()
                if current >= end and not actor.problem:
                    # The deadline may have passed while reading the relay.
                    actor.sync()
                delay = schedule.delay(state, bool(actor.problem), end, current, local_relay=actor.role == "operator")
                if end <= current:
                    status = "Session expired. Saved receipts remain available. Start a new pair for new work."
                elif actor.problem:
                    status = actor.problem
                else:
                    status = "Relay responded. This does not confirm the other person's presence."
            except Exception:
                status = "Cannot check saved state. Stop and preserve the complete case."
                delay = OFFLINE_S[-1]
        if status != previous:
            print(status, flush=True)
            previous = status
        if delay is None:
            return
        actor.wake.wait(delay)
