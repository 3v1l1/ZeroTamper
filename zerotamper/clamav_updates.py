"""Opt-in management of packaged FreshClam units. No service installation."""
from dataclasses import dataclass
import subprocess

from .trusted_exec import find_executable, trusted_run

UNITS = ("freshclam.service", "clamav-freshclam.service", "clamav-freshclam-once.timer", "freshclam.timer")
SHOW = "--property=Id,LoadState,ActiveState,UnitFileState"
BASE = ("systemctl", "--system", "--no-pager")


@dataclass(frozen=True)
class State:
    unit: str = ""
    enabled: str = ""
    active: str = ""
    note: str = ""

    @property
    def controls(self):
        return (self.unit in UNITS and self.enabled in ("enabled", "disabled")
                and self.active in ("active", "inactive", "failed"))

    def allows(self, action):
        if not self.controls:
            return False
        if action == "enable":
            return self.enabled != "enabled" or self.active != "active"
        if action == "disable":
            return self.enabled == "enabled" or self.active == "active"
        return False

    def describe(self):
        if not self.unit:
            return self.note or "Automatic update status unavailable."
        text = f"{self.unit}  •  At boot: {self.enabled}  •  Current state: {self.active}"
        if self.enabled == "static":
            return text + "\nThis service requires a scheduler. No supported FreshClam timer was found."
        if self.enabled.startswith("masked"):
            return text + "\nThis unit is masked. Check your system configuration."
        if self.unit.endswith(".timer") and self.active == "active":
            return text + "\nScheduled checks are active. Check local signature freshness below."
        return text


def inspect():
    found = {}
    for unit in UNITS:
        result = trusted_run([*BASE, "show", SHOW, unit], cwd="/", stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=4)
        if len(result.stdout) > 4096:
            return State(note="Unexpected service response.")
        fields = dict(line.split("=",1) for line in result.stdout.decode("ascii").splitlines() if "=" in line)
        if fields.get("LoadState") == "not-found":
            continue
        if result.returncode or fields.get("LoadState") not in ("loaded","masked"):
            return State(note="Cannot read system services. Check systemd availability.")
        name = fields.get("Id")
        if name not in UNITS:
            return State(note="Unexpected FreshClam unit alias. Check system settings.")
        state = State(name,fields.get("UnitFileState") or "unknown",fields.get("ActiveState") or "unknown")
        found[name] = state
    if not found:
        return State(note="No supported FreshClam service found. Check your distribution’s ClamAV package.")
    # openSUSE runs a static one-shot service from freshclam.timer.
    # A running/failed one-shot is not a second scheduler.
    worker = found.get("freshclam.service")
    if worker and worker.enabled == "static" and "freshclam.timer" in found:
        del found["freshclam.service"]
    current = [s for s in found.values() if s.enabled.startswith("enabled") or s.active != "inactive"]
    if len(current) > 1:
        return State(note="Multiple FreshClam units enabled or running. Resolve the overlap in system settings.")
    if current:
        return current[0]
    return next((s for s in found.values() if s.controls),next(iter(found.values())))


def signatures():
    try:
        from .clamav_freshness import probe_database_freshness
        path = find_executable("clamscan")
        if path:
            level, _ = probe_database_freshness(path)
            return {"fresh":"Fresh", "aging":"Aging", "stale":"Stale",
                    "unverified":"Unverified"}.get(str(level).lower(), "Unknown")
    except (ImportError, OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    return "Unavailable"


def check(action=None, expected=None):
    note = ""
    try:
        state = inspect()
        if action is not None:
            if not isinstance(expected, State) or state != expected or not state.allows(action):
                return state, signatures(), "Service state changed or action unavailable. Refresh before retrying."
            # Only fixed system unit names and actions, with systemd's own authorization.
            result = trusted_run([*BASE, action, "--now", state.unit], cwd="/",
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=90)
            state = inspect()
            wanted = ("enabled","active") if action == "enable" else ("disabled","inactive")
            if result.returncode:
                note = "Request cancelled or failed. Check administrator authorization and the service state."
            elif state.unit != expected.unit or (state.enabled,state.active) != wanted:
                note = "Change not confirmed. Refresh to check the current state."
            elif action == "enable":
                note = ("Automatic checks scheduled. The next download follows the system timer."
                        if state.unit.endswith(".timer") else
                        "Automatic updates enabled. Refresh after the download finishes, then run a new scan.")
            else:
                note = "Automatic updates disabled. Keep signatures current manually."
    except subprocess.TimeoutExpired:
        state = State(note="Request timed out. Refresh to verify the current state.")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        state = State(note="Trusted systemctl or system services unavailable.")
    return state, signatures(), note


def confirm(parent, action, state):
    from PySide6.QtWidgets import QMessageBox
    if not state.allows(action):
        return False
    text = ("Enable automatic ClamAV signature downloads and start the updater now? "
            "FreshClam will periodically contact its configured update servers, even when ZeroTamper is closed."
            if action == "enable" else
            "Stop automatic ClamAV signature updates and disable them at boot? "
            "Other applications may also rely on these signatures.")
    return QMessageBox.question(parent, "ClamAV automatic updates",
        text + "\n\nThis changes " + state.unit + " for all users. Your desktop may request administrator approval.",
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes


def build_controls(owner, layout):
    from queue import Queue, Empty
    from threading import Thread
    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtWidgets import QLabel, QPushButton, QHBoxLayout

    status = QLabel("Open Settings to check the local service.")
    status.setObjectName("freshclamStatus")
    status.setTextFormat(Qt.TextFormat.PlainText)
    status.setWordWrap(True)
    layout.addWidget(status)
    buttons = QHBoxLayout()
    enable = QPushButton("Enable auto-updates")
    disable = QPushButton("Disable auto-updates")
    refresh = QPushButton("Refresh status")
    for button, name in ((enable,"enableFreshClam"),(disable,"disableFreshClam"),(refresh,"refreshFreshClam")):
        button.setObjectName(name)
        buttons.addWidget(button)
    layout.addLayout(buttons)
    enable.setEnabled(False)
    disable.setEnabled(False)
    timer = QTimer(owner)
    replies = Queue()
    owner.updater_busy = False
    owner.updater_state = State()

    def finish():
        try:
            state, fresh, note = replies.get_nowait()
        except Empty:
            return
        timer.stop()
        owner.updater_busy = False
        owner.updater_state = state
        status.setText("\n".join(filter(None,[state.describe(),"Local signatures: "+fresh,note])))
        enable.setEnabled(state.allows("enable"))
        disable.setEnabled(state.allows("disable"))
        refresh.setEnabled(True)

    def background(action, expected):
        try:
            answer = check(action, expected)
        except Exception:
            answer = (State(note="Status unavailable. Refresh to retry."),"Unknown","")
        replies.put(answer)

    def request(action=None):
        if timer.isActive():
            return
        expected = owner.updater_state
        if action is not None and not confirm(owner, action, expected):
            return
        owner.updater_busy = action is not None
        for button in (enable,disable,refresh):
            button.setEnabled(False)
        status.setText("Checking local status…" if action is None else "Waiting for system authorization and service confirmation…")
        timer.start(100)
        Thread(target=background,args=(action,expected),daemon=True).start()

    timer.timeout.connect(finish)
    enable.clicked.connect(lambda *_: request("enable"))
    disable.clicked.connect(lambda *_: request("disable"))
    refresh.clicked.connect(lambda *_: request())
    return request
