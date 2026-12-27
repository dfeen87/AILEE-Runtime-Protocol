"""Local, informational host pressure only. No proof, scheduling or authority side effects."""
from dataclasses import dataclass
import math
import os
import time
import plistlib
import subprocess
import sys
from xml.parsers.expat import ExpatError


@dataclass(frozen=True)
class HostSample:
    source: str
    pid: int
    observed_ns: int
    monotonic_ns: int
    cpus: int | None
    load: float | None
    power_watts: None = None


def capture():
    try:
        value = os.getloadavg()[0]
    except (OSError, AttributeError):
        value = None
    return HostSample("os.getloadavg/1m", os.getpid(), time.time_ns(),
                      time.monotonic_ns(), os.cpu_count(), value)


def suggest_delay_ns(sample, now, deadline, reserve):
    """Shadow suggestion for optional work. Never sleep or change a deadline."""
    if (type(sample) is not HostSample or sample.source != "os.getloadavg/1m"
            or sample.pid != os.getpid() or sample.power_watts is not None
            or not all(type(i) is int and i >= 0 for i in
                       (now, deadline, reserve, sample.monotonic_ns, sample.observed_ns))
            or not 0 <= now-sample.monotonic_ns <= 1_000_000_000
            or type(sample.cpus) is not int or sample.cpus != os.cpu_count() or sample.cpus < 1
            or type(sample.load) is not float or not math.isfinite(sample.load)
            or sample.load < sample.cpus):
        return 0
    return max(0, min(10_000_000, deadline-now-reserve))


def host_counters():
    """Raw host-wide registry snapshots only. No unit, cadence or attribution claim."""
    if sys.platform != "darwin":
        return None
    try:
        payload = subprocess.check_output(["/usr/sbin/ioreg", "-r", "-c", "AppleSmartBattery", "-a"],
                                          env={"PATH": ""}, timeout=2, stderr=subprocess.DEVNULL)
        battery, = plistlib.loads(payload)
        readings = battery.get("PowerTelemetryData")
        if type(readings) is not dict:
            return None
        keys = ("SystemPowerIn", "SystemLoad", "BatteryPower", "SystemEnergyConsumed",
                "SystemLoadAccumulatorCount", "PowerTelemetryErrorCount")
        raw = {k: readings[k] for k in keys if type(readings.get(k)) is int}
        if not raw:
            return None
        return dict(source="IORegistry/AppleSmartBattery/PowerTelemetryData",
                    observed_ns=time.time_ns(), raw=raw,
                    charging=battery.get("IsCharging") if type(battery.get("IsCharging")) is bool else None,
                    external_power=battery.get("ExternalConnected")
                    if type(battery.get("ExternalConnected")) is bool else None)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError,
            plistlib.InvalidFileException, ExpatError):
        return None
