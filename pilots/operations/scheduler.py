"""Single-owner FIFO for optional, exact proof replays only.

No transport, sleep, fee input, signing, heartbeat or verification verdict.
The host supplies the selected origin outside the observation stream.
"""
from collections import deque
from dataclasses import dataclass
import os
import time

from pilots.mainnet import chain_view as cv, federated_aggregation as aggregation
from pilots.mainnet import federated_shadow as shadow
from .metrics import HostSample

MS = 1_000_000
MAX_QUEUE = 4
MAX_WAIT = 250*MS
MAX_AGE = 150*MS
RESERVE = 15_000*MS
POLICY = "local-regtest-replay-v1"
require = cv.require


@dataclass(frozen=True)
class Origin:
    source: str
    epoch: str
    height: int
    tip: str


@dataclass(frozen=True)
class Window:
    origin: Origin
    sequence: int
    start: int
    end: int
    network: str
    blocks: int
    headers: int
    tip: str
    ibd: bool
    progress: float
    calls: tuple[int, ...]
    host: HostSample
    channel: dict | None


@dataclass(frozen=True)
class Ticket:
    ordinal: int
    arrived: int
    deadline: int


@dataclass(frozen=True)
class Forecast:
    cutoff: int
    predicted_us: int


def _compatible(w, origin, now, previous, end):
    if type(w) is not Window or type(w.origin) is not Origin or w.origin != origin:
        return False
    if not (w.network == "regtest" and w.tip == origin.tip and w.ibd is False
            and cv.strict_int(w.blocks, origin.height, origin.height)
            and cv.strict_int(w.headers, w.blocks, w.blocks)
            and type(w.progress) is float and 0.99 <= w.progress <= 1.0
            and cv.strict_int(w.sequence, previous+1, previous+1)
            and cv.strict_int(w.start, max(end, now-MAX_AGE), now)
            and cv.strict_int(w.end, w.start+1, now)
            and type(w.calls) is tuple and len(w.calls) in (1, 9)
            and all(cv.strict_int(n, 1, 100*MS) for n in w.calls)
            and sum(w.calls) <= w.end-w.start):
        return False
    h, c = w.host, w.channel
    if not (type(h) is HostSample and h.source == "os.getloadavg/1m"
            and h.pid == os.getpid() and type(h.cpus) is int and h.cpus == os.cpu_count()
            and h.cpus > 0 and type(h.load) is float and 0 <= h.load <= 2*h.cpus
            and h.power_watts is None and cv.strict_int(h.monotonic_ns, w.start, now)
            and type(h.observed_ns) is int and 0 <= time.time_ns()-h.observed_ns <= MAX_AGE):
        return False
    # Require a recent local sensor channel, never interpret its magnitude
    # as energy or use it to increase the admission budget.
    if not (type(c) is dict and c.get("source") == "IORegistry/AppleSmartBattery/PowerTelemetryData"
            and cv.strict_int(c.get("observed_ns"), h.observed_ns-2_000*MS, h.observed_ns)
            and type(c.get("raw")) is dict):
        return False
    raw = c["raw"]
    return (cv.strict_int(raw.get("PowerTelemetryErrorCount"), 0, 0)
            and cv.strict_int(raw.get("SystemLoad"), 1, 10**7)
            and cv.strict_int(raw.get("SystemPowerIn"), 0, 10**7))


class LocalScheduler:
    """One noncritical replay at a time. No learned input can affect dispatch."""
    model_activated = False

    def __init__(self, origin, *, enabled=False, policy=POLICY, clock=time.monotonic_ns):
        require(type(origin) is Origin and cv.strict_int(origin.height, 1, cv.MAX_HEIGHT)
                and all(cv.lower_hex(x, 64) and x != "0"*64
                        for x in (origin.source, origin.epoch, origin.tip)), "ERR_LOCAL_ORIGIN")
        self.origin = origin
        self._enabled = enabled is True and type(policy) is str and policy == POLICY
        self._clock = clock
        self._last = self._end = self._sequence = self._serial = 0
        self._active = None
        self._waiting = deque()
        self._history = deque(maxlen=5)
        self._reset()

    def _reset(self):
        self._history.clear()
        self._proposal = None
        self._busy = False
        self._streak = 0

    def _now(self):
        now = self._clock()
        if type(now) is not int or now < self._last:
            # A new owner and epoch must explicitly resubmit interrupted work.
            self._reset()
            self._enabled = False
            interrupted = self._active is not None or bool(self._waiting)
            self._active = None
            self._waiting.clear()
            if type(now) is not int or now < 0 or interrupted:
                raise cv.ViewRefused("ERR_LOCAL_CLOCK")
        self._last = now
        if now-self._end >= MAX_AGE:
            self._reset()
        return now

    @property
    def proposal(self):
        if not self._enabled:
            return None
        self._now()
        return self._proposal

    def review(self, candidate):
        """Only the most recent local, in-memory proposal is reviewable."""
        return candidate is not None and candidate is self.proposal

    def _learn(self, w):
        # Five causal windows, six local RPC latency quantiles in microseconds.
        # Reuse v50L's bounded estimator and v50M's fixed-point arithmetic.
        # These are local samples, never votes or fee features.
        self._proposal = None
        if len(w.calls) != 9:
            self._history.clear()
            return
        values = sorted(w.calls)
        row = [max(1, shadow.div0(values[i], 1000)) for i in (0, 1, 3, 4, 6, 8)]
        self._history.append((w.end, row))
        # The history can span five fresh windows. A proposal itself still
        # expires after one MAX_AGE interval, as does a live pressure signal.
        if len(self._history) < 5 or w.end-self._history[0][0] >= 5*MAX_AGE:
            return
        result = aggregation.robust_summary([x for _, x in self._history], 1, 2000)
        if result["joint_support_count"] >= result["required_joint_support"]:
            # Clipped next-window latency forecast, for scoring only.
            self._proposal = Forecast(w.end, max(1, min(100_000, result["median_delta_q"][-1])))

    def observe(self, w):
        now = self._now()
        if not self._enabled or not _compatible(w, self.origin, now, self._sequence, self._end):
            self._reset()
            return "fallback"
        self._sequence, self._end = w.sequence, w.end
        # Duty is the fraction of local observation time occupied by RPC.
        # It is not Core CPU utilization or a claim about peer traffic.
        high = (sum(w.calls)*4 >= 3*(w.end-w.start) or max(w.calls) >= 5*MS
                or w.host.load >= w.host.cpus)
        self._streak = self._streak+1 if high != self._busy else 0
        if self._streak == 2:
            self._busy, self._streak = high, 0
        self._learn(w)
        return "busy" if self._busy else "baseline"

    def enqueue(self, deadline):
        now = self._now()
        require(len(self._waiting) < MAX_QUEUE, "ERR_LOCAL_BACKPRESSURE")
        require(cv.strict_int(deadline, now+RESERVE, now+30_000*MS), "ERR_LOCAL_DEADLINE")
        self._serial += 1
        job = Ticket(self._serial, now, deadline)
        self._waiting.append(job)
        return job

    def poll(self):
        """Return a bounded wake interval or an admitted ticket. No verdict."""
        now = self._now()
        require(self._active is None and self._waiting, "ERR_LOCAL_QUEUE")
        job = self._waiting[0]
        if now > job.deadline-RESERVE:
            self._waiting.popleft()
            raise cv.ViewRefused("ERR_LOCAL_DEADLINE")
        if self._busy:
            wake = min(job.arrived+MAX_WAIT, job.deadline-RESERVE, self._end+MAX_AGE)
            if wake > now:
                return wake-now, None
        self._active = self._waiting.popleft()
        return 0, job

    def complete(self, job):
        now = self._now()
        require(type(job) is Ticket and job is self._active, "ERR_LOCAL_OWNER")
        self._active = None
        require(now < job.deadline, "ERR_LOCAL_LATE")
