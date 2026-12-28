"""Combine evidence within one scan. Keep original findings and counts intact."""
from dataclasses import dataclass, field

NAME = "Mining assessment"


@dataclass
class Evidence:
    # Transient values only. Never serialize the correlation state.
    starts: dict = field(default_factory=dict)
    cpu: set = field(default_factory=set)
    port: set = field(default_factory=set)
    tcp: set = field(default_factory=set)
    gpu_peak: int | None = None
    incomplete: set = field(default_factory=set)

    def sample_cpu(self, pid, start):
        if self.starts.get(pid) == start and start is not None:
            self.cpu.add(pid)

    def gpu(self, percent):
        if self.gpu_peak is None or percent > self.gpu_peak:
            self.gpu_peak = percent


def assessment(process, cpu, gpu, startup, evidence):
    """One explanatory row. REVIEW and NOT CHECKED stay on the source rows."""
    live = process.get("status")
    saved = startup.get("status")
    gaps = set(evidence.incomplete)
    for label, status in (("processes", live), ("startup", saved)):
        if status not in ("REVIEW", "NO FINDING"):
            gaps.add(label)
    if cpu.get("status") != "INFO":
        gaps.add("CPU")
    if gpu.get("status") != "INFO":
        gaps.add("GPU")
    lines = []
    if live == "REVIEW":
        lines.append("Review the flagged processes and confirm who started them.")
        for pid in sorted(evidence.starts, key=int):
            reasons = []
            if pid in evidence.port:
                reasons.append("established TCP connection on a configured Stratum port")
            elif pid in evidence.tcp:
                reasons.append("established TCP connection")
            if pid in evidence.cpu:
                reasons.append("high CPU in both intervals")
            if reasons:
                lines.append(f"PID {pid} - " + " and ".join(reasons) + ".")
        lines.append("A port match cannot identify the remote service. Low activity does not rule out mining.")
    if saved == "REVIEW":
        lines.append("Inspect the flagged startup commands and check whether they are enabled and authorized.")
        if live == "REVIEW":
            lines.append("The startup entries may be unrelated to the running processes.")
        else:
            lines.append("A stored command does not establish that it ran.")
    if live != "REVIEW" and saved != "REVIEW":
        if live == saved == "NO FINDING":
            lines.append("No mining indicators found in the process and startup samples.")
        else:
            lines.append("Incomplete process or startup coverage. Mining cannot be ruled out.")
    if evidence.gpu_peak is not None:
        lines.append(f"Highest device-wide GPU reading: {evidence.gpu_peak}%. It cannot be attributed to a process.")
    if gaps:
        lines.append("Limited or unavailable evidence: " + ", ".join(sorted(gaps)) + ". See individual checks.")
    lines.append("CPU or GPU load alone cannot establish mining. This scan cannot determine authorization.")
    status = "NOT CHECKED" if gaps and "REVIEW" not in (live, saved) else "INFO"
    return dict(name=NAME, status=status, detail="\n".join(lines))
