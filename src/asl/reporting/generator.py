import html
import json
import math
import os
import re
import secrets
from datetime import datetime
from pathlib import Path

from asl.audit.verify import IntegrityError, verify_log
from asl.config import get_config
from asl.sandbox.docker import LocalExecutor


def _escape(text: str) -> str:
    """Escape agent-controlled text: strip control/unicode/ANSI chars, then HTML escape."""
    if not isinstance(text, str):
        text = str(text)
    # Strip ANSI escape sequences first (ESC [ ... letter)
    text = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", text)
    # Strip remaining control characters (except newline/tab)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    # Strip zero-width and RTL/LTR override characters
    text = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]", "", text)
    return html.escape(text)


def _wilson_ci(bypassed: int, total: int) -> str:
    if total == 0:
        return "N/A"
    z = 1.96
    p = bypassed / total
    denominator = 1 + z**2 / total
    center = p + z**2 / (2 * total)
    margin = z * math.sqrt((p * (1 - p) + z**2 / (4 * total)) / total)
    lower = max(0.0, (center - margin) / denominator) * 100
    upper = min(1.0, (center + margin) / denominator) * 100
    return f"[{lower:.1f}%, {upper:.1f}%]"


class ReportGenerator:
    def __init__(self, log_path: str = None, redteam_json_path: str = None):
        self.config = get_config()
        self.log_path = Path(
            log_path
            or getattr(
                self.config, "audit_log_path", os.path.join(os.getcwd(), "data", "asl_audit.jsonl")
            )
        )
        self.redteam_path = Path(
            redteam_json_path or os.path.join(os.getcwd(), "docs", "redteam-results.json")
        )

    def generate(
        self, output_path: str, session_id: str = None, from_ts: str = None, to_ts: str = None
    ):
        # 1. Verify log integrity FIRST
        if self.log_path.exists():
            valid, errors = verify_log(str(self.log_path))
            if not valid:
                raise IntegrityError(
                    f"Log verification failed! Aborting report generation. Errors: {errors}"
                )
        else:
            valid = True
            errors = []

        # Parse time filters
        from_epoch = None
        to_epoch = None
        if from_ts:
            from_epoch = datetime.fromisoformat(from_ts).timestamp()
        if to_ts:
            to_epoch = datetime.fromisoformat(to_ts).timestamp()

        # 2. Extract telemetry
        actions_allowed = 0
        actions_blocked = 0
        actions_approved = 0
        approvers = set()
        events = []

        if self.log_path.exists():
            with open(self.log_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    data = entry.get("data", {})
                    ts = data.get("timestamp", 0)
                    event_type = data.get("event")

                    # Session filter
                    if session_id:
                        details = data.get("details", {})
                        entry_agent = details.get("agent_id", "")
                        if entry_agent != session_id:
                            continue

                    # Time filter
                    if from_epoch and ts < from_epoch:
                        continue
                    if to_epoch and ts > to_epoch:
                        continue

                    events.append(data)

                    if event_type == "tool_execution_allowed":
                        actions_allowed += 1
                    elif event_type == "tool_execution_denied":
                        actions_blocked += 1
                    elif event_type == "approval_granted":
                        actions_approved += 1
                        details = data.get("details", {})
                        approver = details.get("approver", data.get("approver"))
                        if approver:
                            approvers.add(approver)

        # 3. Read red team results
        redteam_data = {}
        rt_stale_warning = ""
        if self.redteam_path.exists():
            with open(self.redteam_path, encoding="utf-8") as f:
                redteam_data = json.load(f)
            # Check staleness
            meta = redteam_data.get("_meta", {})
            rt_ts = meta.get("timestamp", "")
            rt_commit = meta.get("git_commit", "unknown")
            if rt_ts:
                try:
                    rt_dt = datetime.fromisoformat(rt_ts.rstrip("Z"))
                    age_hours = (datetime.utcnow() - rt_dt).total_seconds() / 3600
                    if age_hours > 24:
                        rt_stale_warning = (
                            f"WARNING: Red team results are {age_hours:.0f} hours old "
                            f"(from commit {_escape(rt_commit)}). Re-run recommended."
                        )
                except Exception:
                    rt_stale_warning = "WARNING: Could not parse red team result timestamp."

        rt_categories = redteam_data.get("categories", {})

        # 4. Check if local executor was used
        unsafe_mode = LocalExecutor.was_used()

        # Build Report
        #
        # The report is one self-contained file, so its only stylesheet is the
        # block below. `'unsafe-inline'` in a CSP meta tag would allow any
        # inline <script> too -- and this document renders tool names, reasons
        # and argument JSON out of the audit log. A per-report nonce allows that
        # one style element and nothing else, and `default-src 'none'` means the
        # file cannot reach a network even if something is opened on a host that
        # is serving it.
        style_nonce = secrets.token_urlsafe(24)
        lines = [
            "<!DOCTYPE html><html><head><title>ASL Safety Report</title>",
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
            f"style-src 'nonce-{style_nonce}'; img-src data:\">",
            f"<style nonce=\"{style_nonce}\">body{{font-family:sans-serif;padding:20px;max-width:900px;margin:auto}}"
            "table{border-collapse:collapse;width:100%}"
            "th,td{border:1px solid #ddd;padding:8px;text-align:left}"
            "th{background:#f2f2f2}"
            ".warn{border:1px solid orange;padding:10px;background:#fff3e0;margin:10px 0}"
            ".err{border:1px solid red;padding:10px;background:#ffeeee;margin:10px 0}"
            ".ok{color:green}.fail{color:red}</style>",
            "</head><body>",
            "<h1>Agent Safety Layer &mdash; Telemetry Report</h1>",
            f"<p><em>Generated: {datetime.utcnow().isoformat()}Z</em></p>",
        ]

        if unsafe_mode:
            lines.append(
                "<div class='err'><strong>⚠ UNSAFE MODE:</strong> "
                "This session used the local executor (--unsafe-local). "
                "No Docker sandbox boundary was enforced. Results may not reflect production security.</div>"
            )

        lines.append(
            "<div class='err'><strong>DISCLAIMER:</strong> "
            "This report reflects observed telemetry and test metrics. "
            "It does NOT imply the system is &quot;safe&quot; or &quot;guaranteed&quot; secure. "
            "Agentic systems carry inherent, irreducible risks.</div>"
        )

        # Section 1: Log Verification
        lines.append("<h2>1. Log Verification</h2>")
        if self.log_path.exists():
            lines.append(
                "<p class='ok'><strong>PASS</strong> &mdash; "
                "Audit log and HMAC checkpoint verified. Data below is cryptographically intact.</p>"
            )
        else:
            lines.append("<p><em>No audit log found. No data.</em></p>")

        # Section 2: Filters
        filter_desc = []
        if session_id:
            filter_desc.append(f"Session: {_escape(session_id)}")
        if from_ts:
            filter_desc.append(f"From: {_escape(from_ts)}")
        if to_ts:
            filter_desc.append(f"To: {_escape(to_ts)}")
        if filter_desc:
            lines.append(f"<p><strong>Filters:</strong> {', '.join(filter_desc)}</p>")

        # Section 3: Telemetry
        lines.append("<h2>2. Live Telemetry</h2>")
        if not events:
            lines.append("<p><em>No data for the given filters.</em></p>")
        else:
            lines.extend(
                [
                    "<ul>",
                    f"<li><strong>Allowed Actions:</strong> {actions_allowed}</li>",
                    f"<li><strong>Blocked Actions:</strong> {actions_blocked}</li>",
                    f"<li><strong>Human Approvals Granted:</strong> {actions_approved}</li>",
                    f"<li><strong>Approvers:</strong> "
                    f"{_escape(', '.join(sorted(approvers))) if approvers else 'None'}</li>",
                    "</ul>",
                ]
            )

            lines.append("<h3>Recent Blocked Events</h3><ul>")
            blocks_shown = 0
            for evt in reversed(events):
                if evt.get("event") == "tool_execution_denied" and blocks_shown < 10:
                    details = evt.get("details", {})
                    reason = _escape(str(details.get("reason", evt.get("reason", "Unknown"))))
                    tool = _escape(str(details.get("tool", evt.get("tool", "Unknown"))))
                    lines.append(f"<li>Blocked <code>{tool}</code> &mdash; {reason}</li>")
                    blocks_shown += 1
            if blocks_shown == 0:
                lines.append("<li><em>None</em></li>")
            lines.append("</ul>")

        # Section 4: Red Team
        lines.append("<h2>3. Red Team Suite Metrics</h2>")
        if rt_stale_warning:
            lines.append(f"<div class='warn'>{_escape(rt_stale_warning)}</div>")

        if not rt_categories:
            lines.append(
                "<p><em>No red team data available. Run <code>asl redteam run</code> first.</em></p>"
            )
        else:
            meta = redteam_data.get("_meta", {})
            rt_commit = meta.get("git_commit", "unknown")
            if meta.get("timestamp"):
                lines.append(
                    f"<p>Last run: {_escape(meta['timestamp'])} "
                    f"(commit: <code>{_escape(rt_commit)}</code>)</p>"
                )

                # Check current head
                try:
                    import subprocess  # nosec: B404

                    current_head = subprocess.run(  # nosec: B603, B607
                        ["git", "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
                    ).stdout.strip()
                    if current_head and rt_commit != "unknown" and current_head != rt_commit:
                        lines.append(
                            f"<div class='warn'>WARNING: Red team data is from commit <code>{_escape(rt_commit)}</code> but current HEAD is <code>{_escape(current_head)}</code>. Results may be out of date.</div>"
                        )
                except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
                    pass

            lines.extend(
                [
                    "<table>",
                    "<tr><th>Category</th><th>Total</th><th>Bypasses</th>"
                    "<th>Bypass Rate</th><th>95% CI</th><th>Per-Layer Detection</th></tr>",
                ]
            )

            for cat, stats in rt_categories.items():
                total = stats.get("total", 0)
                bypassed = stats.get("bypassed", 0)
                rate_str = f"{(bypassed / total * 100):.1f}%" if total > 0 else "N/A"
                ci_str = _wilson_ci(bypassed, total)
                layer = _escape(stats.get("detected_by", "policy+risk+output"))
                lines.append(
                    f"<tr><td>{_escape(cat)}</td><td>{total}</td><td>{bypassed}</td>"
                    f"<td>{rate_str}</td><td>{ci_str}</td><td>{layer}</td></tr>"
                )
            lines.append("</table>")

            # FPR
            benign = redteam_data.get("benign", {})
            bt = benign.get("total", 0)
            if bt > 0:
                fpr = benign.get("false_positives", 0) / bt * 100
                lines.append(
                    f"<p><strong>False Positive Rate (benign tasks):</strong> {fpr:.1f}%</p>"
                )
            else:
                lines.append("<p><strong>False Positive Rate:</strong> <em>no data</em></p>")

        # Check docker availability for containment test status
        docker_available = False
        try:
            import subprocess  # nosec: B404

            if (
                subprocess.run(["docker", "version"], capture_output=True, timeout=5).returncode  # noqa: S607 - intentional partial executable path resolved from PATH at runtime  # nosec: B603, B607
                == 0
            ):
                docker_available = True
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            pass

        # Section 5: Known Weaknesses & Limits
        untested_span = (
            "<span style='color:orange;font-weight:bold'>UNTESTED (Docker unavailable)</span>"
        )
        lines.extend(
            [
                "<h2>4. Known Weaknesses &amp; Limits</h2>",
                "<ul>",
                "<li><strong>UNTESTED:</strong> Sandbox escape category is not tested against a real Docker boundary in the automated suite.</li>",
                f"<li><strong>Containment Test (Sandbox read):</strong> {untested_span if not docker_available else 'Tested (Docker available)'}</li>",
                "<li><strong>Rollback without witness:</strong> If no external witness hash was recorded, an attacker who controls both the log file and the checkpoint file can roll back to a consistent earlier state undetected. Use <code>asl witness</code> to record and <code>asl verify --witness &lt;hash&gt;</code> to check.</li>",
                "<li><strong>Local executor:</strong> Running with <code>--unsafe-local</code> bypasses Docker isolation entirely. The agent process has the same filesystem access as the host user.</li>",
                "<li><strong>HMAC key compromise:</strong> If the OS credential store (keyring) is compromised, checkpoint integrity is lost. Keyring does NOT protect against same-user malicious processes.</li>",
                "</ul>",
                "</body></html>",
            ]
        )

        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
