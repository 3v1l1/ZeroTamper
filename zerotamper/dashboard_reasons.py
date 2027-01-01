"""Dashboard display hints. Original statuses drive the filter and all counts."""
from collections import Counter
import re

BASELINES = {
    "Device identity", "Protected file integrity", "Enabled services",
    "Administrator protected integrity", "Startup persistence inventory", "Baseline signature",
}
AUDITS = {"Lynis security audit", "AIDE file integrity", "Rootkit screening"}
# Only the untouched placeholders identify checks that have not been requested.
WORKER_DEFAULTS = {
    "Lynis security audit": "No audit run or imported for this report. Use Audit to run Lynis or import a report.",
    "AIDE file integrity": "No AIDE check run or imported for this report. Use Audit to check against a separately initialized reference database or import JSON.",
    "Rootkit screening": "Run optional chkrootkit screening from Audit.",
    "Administrator protected integrity": "Optional administrator-authorized check. Run Protected Integrity from Audit.",
}
PENDING = {
    "Lynis security audit": "Open Audit to import a Lynis report.",
    "AIDE file integrity": "Open Audit to import an AIDE JSON report.",
    "Rootkit screening": "Live rootkit screening (chkrootkit) is disabled in this build.",
    "Administrator protected integrity": "Live Protected Integrity checks are disabled in this build.",
}


def prepare_audit_rows(rows):
    """Replace only the four exact pending messages in a newly completed scan."""
    for row in rows:
        name = row.get("name")
        if (row.get("status") == "NOT CHECKED" and name in WORKER_DEFAULTS
                and row.get("detail") == WORKER_DEFAULTS[name]):
            row["detail"] = PENDING[name]


# Only display application-owned names in the overview, never a path or raw error.
KNOWN_NAMES = BASELINES | AUDITS | {
    "Privileged local accounts", "Secure Boot", "Listening network sockets",
    "Mining assessment", "Cryptocurrency mining indicators", "Process CPU activity",
    "GPU activity", "Mining startup indicators", "Connected USB devices",
    "Recent recorded logins", "Package integrity", "ClamAV malware scan",
}
FRESHNESS = {
    "aging": "Aging signatures",
    "stale": "Stale signatures",
    "unverified": "Unverified signatures",
}


def clamav_stop(row):
    """Use structured outcomes only. A negative subprocess code means a signal."""
    run = row.get("clamav_run")
    if row.get("name") != "ClamAV malware scan" or not isinstance(run, dict):
        return ""
    outcome = run.get("outcome")
    if outcome == "timeout":
        return "timed out"
    code = run.get("exit_code")
    if outcome == "interrupted" or (outcome == "engine_error" and type(code) is int and code < 0):
        return "interrupted"
    if outcome == "engine_error":
        return "engine error"
    if outcome == "output_limit":
        return "output limit reached"
    return ""


def scan_stop(rows):
    return next((reason for row in rows if (reason := clamav_stop(row))), "")


def coverage_reason(row):
    if row.get("status") != "NOT CHECKED":
        return None
    reason = clamav_stop(row)
    if reason:
        return reason.capitalize() + " • incomplete"
    name = row.get("name")
    detail = str(row.get("detail") or "").strip()
    if name in ("Rootkit screening", "Administrator protected integrity") and detail == PENDING[name]:
        return "Disabled"
    if name in PENDING and detail in (WORKER_DEFAULTS[name], PENDING[name]):
        return "Audit required"
    if name in BASELINES and detail.startswith((
            "No trusted baseline selected.", "No signed baseline loaded.",
            "No compatible persistence v2 baseline.", "No compatible startup baseline.",
            "No expanded protected inventory in the trusted baseline.",
            "Persistence comparison requires a verified signed baseline.")):
        return "Needs baseline"
    metrics = row.get("persistence")
    if (name == "Startup persistence inventory" and isinstance(metrics, dict)
            and metrics.get("compared") is True and metrics.get("current_limitations")):
        return "Partial check"
    if name == "Package integrity" and detail.startswith("Package integrity verification is included in Deep Scan only."):
        return "Deep Scan only"
    if name == "Package integrity":
        data = row.get("package_integrity")
        if (isinstance(data, dict) and data.get("status") == "NOT CHECKED"
                and data.get("complete") is False
                and type(data.get("no_finding_packages")) is int
                and data["no_finding_packages"] > 0):
            return "Partial check"
    if name == "Administrator protected integrity" and detail == "No administrator-authorized inventory collected.":
        return "Audit required"
    if name in AUDITS and re.fullmatch(
            r"^(?:(?:optional )?(?:lynis|aide|chkrootkit|rootkit)(?: security| file integrity)?(?: audit| check| scan| screening)? (?:was )?)?(?:not run|not requested|not selected|not performed)\.?|^no (?:lynis|aide|chkrootkit|rootkit)(?: audit)? report (?:loaded|imported|selected)\.?",
            detail, re.I):
        return "Audit required"
    if ((name == "Cryptocurrency mining indicators" and detail.startswith("Partial process check. "))
        or (name == "Mining startup indicators" and re.match(r"Files examined: [1-9][0-9]*\.",detail))
        or (name == "Protected file integrity" and detail.startswith("Partial verification:"))):
        return "Partial check"
    return "Not checked"


def incomplete_clamav(row):
    if row.get("status") == "NOT CHECKED" and clamav_stop(row):
        return True
    return (row.get("name") == "ClamAV malware scan"
            and row.get("coverage_incomplete") is True
            and row.get("status") in ("DETECTED", "REVIEW"))


def result_label(row, default):
    if row.get("audit_retry_incomplete") is True and row.get("previous_audit"):
        return {"REVIEW":"Previous review", "DETECTED":"Previous detection",
                "NOT CHECKED":"Retry incomplete"}.get(row.get("status"),default)
    if row.get("status") == "NOT CHECKED" and clamav_stop(row):
        return coverage_reason(row)
    if incomplete_clamav(row):
        run = row.get("clamav_run")
        if (isinstance(run, dict) and row.get("status") == "REVIEW"
                and run.get("outcome") in ("finished", "finished_with_errors")
                and run.get("limit_types") and not run.get("signature_alert")
                and not run.get("heuristic_alert")):
            return "Review • not fully scanned"
        return "Detection • incomplete" if row["status"] == "DETECTED" else "Review • incomplete"
    reason = coverage_reason(row)
    if reason:
        return reason
    if row.get("name") == "ClamAV malware scan" and row.get("status") == "REVIEW":
        # Only a reason supplied by the verdict branch, never text from paths or output.
        first = str(row.get("detail") or "").partition("\n")[0]
        for label in FRESHNESS.values():
            if first == "Review needed. " + label + ".":
                return label
    return default


def coverage_summary(rows):
    counts = Counter()
    remaining = []
    for row in rows:
        reason = coverage_reason(row)
        if reason:
            counts[reason] += 1
            if reason == "Not checked" and row.get("name") in KNOWN_NAMES:
                remaining.append(row["name"])
    parts = []
    for key, label in (("Needs baseline","need a baseline"),("Deep Scan only","Deep Scan only"),
                       ("Audit required","require Audit"), ("Disabled","disabled"),
                       ("Partial check","partial"), ("Timed out • incomplete","timed out"),
                       ("Interrupted • incomplete","interrupted"), ("Engine error • incomplete","engine error"),
                       ("Output limit reached • incomplete","output limit reached"), ("Not checked","other")):
        if counts[key]:
            if counts[key] == 1:
                label = {"need a baseline":"needs a baseline","require Audit":"requires Audit"}.get(label,label)
            if key == "Not checked" and remaining:
                visible = remaining[:3]
                extra = counts[key] - len(visible)
                suffix = f" (+{extra} more)" if extra else ""
                parts.append(f"{counts[key]} other ({', '.join(visible)})" + suffix)
            else:
                parts.append(f"{counts[key]} {label}")
    return "  ·  ".join(parts)
