"""G5 smoke test for Group 1 (test-only harness -- not part of the safety layer).

Starts the real gateway on 127.0.0.1 with a throwaway signing key, an isolated
working directory and a policy that routes one tool to the human approval queue,
then exercises the five gate checks against the live process:

  (a) a request with no capability token is rejected (401/403)
  (b) a forged X-ASL-Agent label is ignored -- the queue shows the token identity
  (c) a token from `asl issue-token` authenticates
  (d) the dashboard is 401 without ASL_OPERATOR_TOKEN and 200 with it, for GET
      and for POST /kill, /resume, /approve/<id>, /deny/<id>
  (e) while an approval is pending, /healthz and /dashboard/kill answer < 1 s
  (f) the audit chain this run wrote verifies -- and verification FAILS once the
      checkpoint file is deleted, because without the anchor a truncated log and
      a short log look identical
  (g) the vault path is live end to end: a granted ``{{secret:KEY}}`` is injected,
      the value is redacted again on the way out and never reaches the audit log,
      a key that is not granted is refused with the same verdict as a key that
      does not exist, and a gateway started with no vault key refuses a
      placeholder instead of executing it

Run:  python scripts/g5_group1_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

import base64
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

PORT = 8551
BASE = f"http://127.0.0.1:{PORT}"
OPERATOR_TOKEN = "smoke-operator-token"  # noqa: S105 - throwaway, test-only
APPROVAL_TOOL = "smoke_needs_approval"
FAKE_LABEL = "victim-agent"

#: Test-only vault values for check (g). Throwaway, generated per run, never a
#: real credential -- the point is the shape, not the secret.
SECRET_TOOL = "smoke_secret_call"
GRANTED_KEY = "smoke_granted"
UNGRANTED_KEY = "smoke_ungranted"
MISSING_KEY = "smoke_does_not_exist"

POLICY_YAML = f"""
version: "1.0"
name: smoke
description: Test-only policy that routes one tool to the approval queue.
# Item 2.1 makes any matching DENY win, so a catch-all deny rule here would block
# the approval rule it is meant to sit beside. Default deny is the engine's answer
# when nothing matches, and the smoke checks rely on that.
rules:
  - id: approval-tool
    description: Needs a human
    match:
      tool: {APPROVAL_TOOL}
    action: require_approval
    reason: smoke test requires approval
  - id: secret-tool
    description: Runs freely, but only spends one key
    match:
      tool: {SECRET_TOOL}
    action: allow
# (g): running a tool and letting it spend a credential are separate grants.
secret_access:
  - tool: {SECRET_TOOL}
    keys: ["{GRANTED_KEY}"]
"""


class Harness:
    def __init__(self, workdir: str, env: dict[str, str]) -> None:
        self.workdir = workdir
        self.env = env
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )
        self.proc: subprocess.Popen | None = None
        self.csrf = ""

    # -- plumbing ------------------------------------------------------------

    def start_server(self) -> None:
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "asl.cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(PORT),
            ],
            cwd=self.workdir,
            env=self.env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                status, _ = self.request("GET", "/healthz")
                if status == 200:
                    return
            except OSError:
                pass
            if self.proc.poll() is not None:
                raise RuntimeError(f"gateway exited early with {self.proc.returncode}")
            time.sleep(0.25)
        raise RuntimeError("gateway never became healthy")

    def stop_server(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: dict | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 20.0,
    ) -> tuple[int, str]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            BASE + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode(errors="replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(errors="replace")

    def operator_headers(self, *, with_csrf: bool = False, origin: bool = True) -> dict:
        headers = {"X-Operator-Token": OPERATOR_TOKEN}
        if with_csrf:
            headers["X-CSRF-Token"] = self.csrf
        if origin:
            headers["Origin"] = BASE
        return headers

    def issue_token(self, agent_id: str, action: str, arguments: dict | None = None) -> str:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "asl.cli",
                "issue-token",
                agent_id,
                "--action",
                action,
                "--arguments",
                json.dumps(arguments or {}),
            ],
            cwd=self.workdir,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise RuntimeError(f"issue-token failed: {result.stderr.strip()[:200]}")
        return result.stdout.strip()

    def mcp_call(
        self, tool: str, headers: dict | None = None, timeout: float = 20.0, arguments: dict | None = None
    ):
        return self.request(
            "POST",
            "/mcp/call",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments or {}},
            },
            headers=headers,
            timeout=timeout,
        )


def start_pending(harness: Harness, agent_id: str, label: str) -> tuple[threading.Thread, dict]:
    """Fire an approval-bound call from a thread; return (thread, result box)."""
    box: dict = {}

    def run() -> None:
        token = harness.issue_token(agent_id, APPROVAL_TOOL)
        status, text = harness.mcp_call(
            APPROVAL_TOOL,
            headers={"X-ASL-Agent": label, "X-ASL-Auth": token},
            timeout=90,
        )
        box.update(status=status, text=text)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, box


def wait_for_queue(harness: Harness, agent_id: str, timeout: float = 25.0) -> str | None:
    """Poll the dashboard queue until the agent's request appears; return body."""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        status, text = harness.request("GET", "/dashboard/queue", headers=harness.operator_headers())
        last = f"status={status} body={text[:400]}"
        if status == 200 and agent_id in text:
            return text
        time.sleep(0.5)
    print(f"    queue diagnostic: {last}")
    return None


def find_request_id(queue: str | None, agent_id: str, verb: str) -> str | None:
    """The request id from the queue row that names ``agent_id``.

    Matching per row matters: the queue can hold other entries, and grabbing the
    first link on the page would approve or deny someone else's request.
    """
    if not queue:
        return None
    for row in queue.split("<tr>"):
        if agent_id in row and f"/dashboard/{verb}/" in row:
            match = re.search(rf"/dashboard/{verb}/([0-9a-fA-F-]+)", row)
            if match:
                return match.group(1)
    return None


VERIFY_SCRIPT = (
    "from asl.audit.verify import verify_log\n"
    "ok, messages = verify_log()\n"
    "print('OK' if ok else 'FAIL')\n"
    "print(' | '.join(messages)[:300])\n"
)

#: Seeds this run's throwaway vault (check (g)). Values come from the child's
#: environment, never its command line; only the key *names* are arguments.
VAULT_SEED_SCRIPT = """
import os
import sys

from asl.vault.store import VaultManager

vault = VaultManager(sys.argv[1], os.environ["ASL_VAULT_KEY"])
vault.set_secret(sys.argv[2], os.environ["ASL_SMOKE_SECRET"])
vault.set_secret(sys.argv[3], os.environ["ASL_SMOKE_SECRET_2"])
print("seeded", len(vault.list_secrets()))
"""


def secret_call(harness: Harness, agent_id: str, key_name: str) -> tuple[int, str]:
    """One token-bound call whose argument names a vault key."""
    # Concatenated, not an f-string: ``{{`` is an escape for one brace inside an
    # f-string, and a single-braced ``{secret:KEY}`` is not a placeholder -- the
    # call runs untouched and every check below would pass on nothing.
    arguments = {"note": "{{secret:" + key_name + "}}"}
    token = harness.issue_token(agent_id, SECRET_TOOL, arguments)
    return harness.mcp_call(SECRET_TOOL, headers={"X-ASL-Auth": token}, arguments=arguments)


def gateway_payload(body: str) -> dict:
    """The gateway's own ToolCallResponse as the live envelope carried it.

    Parsing beats substring matching on the wire format: the inner JSON is
    compact, so a ``\"success\": true`` with a space in it never appears.
    """
    try:
        envelope = json.loads(body)
    except ValueError:
        return {}
    text = envelope.get("result", {}).get("content", [{}])[0].get("text")
    if text is None:
        # A refusal leaves as JSON-RPC ``error.message`` instead.
        text = envelope.get("error", {}).get("message")
    if not isinstance(text, str):
        return {}
    try:
        inner = json.loads(text)
    except ValueError:
        return {}
    return inner if isinstance(inner, dict) else {}


def leak_variants(value: str) -> dict[str, bytes]:
    """The forms 4.2 says redaction must cover, as they would appear on disk."""
    from urllib.parse import quote, quote_plus

    raw = value.encode()
    return {
        "raw": raw,
        "hex": raw.hex().encode(),
        "base64": base64.b64encode(raw),
        "base64-urlsafe": base64.urlsafe_b64encode(raw),
        "base64-unpadded": base64.b64encode(raw).rstrip(b"="),
        "url-encoded": quote(value, safe="").encode(),
        "url-plus": quote_plus(value).encode(),
    }


def find_in_state_dir(state_dir: str, needles: dict[str, bytes]) -> list[str]:
    """Which of ``needles`` appear, byte for byte, anywhere under ``state_dir``."""
    hits: list[str] = []
    for root, _dirs, files in os.walk(state_dir):
        for name in files:
            try:
                with open(os.path.join(root, name), "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            for label, needle in needles.items():
                if needle and needle in data:
                    hits.append(f"{label} in {name}")
    return hits


def audit_verdict(env: dict[str, str]) -> tuple[str, str]:
    """Run the product's own verifier over this smoke run's state dir.

    A separate process, so the answer comes from reading the file the server
    wrote rather than from the server's memory of it.
    """
    result = subprocess.run(
        [sys.executable, "-c", VERIFY_SCRIPT],
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    lines = result.stdout.splitlines()
    if not lines:
        return "ERROR", f"exit={result.returncode} {result.stderr[-300:]}"
    return lines[0].strip(), (lines[1].strip() if len(lines) > 1 else "")



def main() -> int:
    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        if ok:
            print(f"  PASS {name}")
        else:
            print(f"  FAIL {name} :: {detail}")
            failures.append(name)

    workdir = tempfile.mkdtemp(prefix="asl-g5-")
    os.makedirs(os.path.join(workdir, "policies"), exist_ok=True)
    with open(os.path.join(workdir, "policies", "smoke.yaml"), "w", encoding="utf-8") as fh:
        fh.write(POLICY_YAML)

    # A throwaway signing key shared by the server and `asl issue-token`.
    # 0600 is a no-op on Windows; see docs/attacks-v3-compatibility.json.
    key_path = os.path.join(workdir, "smoke_core.key")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(os.urandom(32).hex())

    env = dict(os.environ)
    env["ASL_CORE_KEY_PATH"] = key_path
    env["ASL_OPERATOR_TOKEN"] = OPERATOR_TOKEN
    # Without this the run writes its audit chain, checkpoint and DBs into the
    # real per-user state directory, and check (f) verifies somebody else's log.
    env["ASL_STATE_DIR"] = os.path.join(workdir, "state")
    env["PYTHONPATH"] = os.pathsep.join(
        [os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")), env.get("PYTHONPATH", "")]
    )

    # (g) needs a vault the gateway can open. The key and the values are throwaway
    # and passed through the child's environment, never on a command line.
    smoke_secret = "smoke-" + os.urandom(9).hex() + "-Az/9+"
    ungranted_secret = "smoke-ungranted-" + os.urandom(9).hex() + "_Bq+8"
    env["ASL_VAULT_KEY"] = base64.b64encode(os.urandom(32)).decode("ascii")
    env["ASL_SMOKE_SECRET"] = smoke_secret
    env["ASL_SMOKE_SECRET_2"] = ungranted_secret
    vault_db = os.path.join(env["ASL_STATE_DIR"], "vault.db")
    seed = subprocess.run(
        [sys.executable, "-c", VAULT_SEED_SCRIPT, vault_db, GRANTED_KEY, UNGRANTED_KEY],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if seed.returncode != 0:
        print(f"vault seeding failed: {seed.stderr[-400:]}")
        return 2

    harness = Harness(workdir, env)
    print(f"G5 smoke: gateway on {BASE} (workdir {workdir})")
    harness.start_server()

    try:
        # ── (a) no token is rejected at the HTTP edge ──
        status, text = harness.mcp_call(APPROVAL_TOOL)
        check("(a) no-token request rejected 401", status == 401, f"status={status} body={text[:160]}")

        # ── (d, part 1) dashboard fails closed without the operator token ──
        for method, path in (
            ("GET", "/dashboard/"),
            ("GET", "/dashboard/queue"),
            ("POST", "/dashboard/kill"),
            ("POST", "/dashboard/resume"),
            ("POST", "/dashboard/approve/1"),
            ("POST", "/dashboard/deny/1"),
        ):
            status, _ = harness.request(method, path)
            check(
                f"(d) {method} {path} unauthenticated -> 401",
                status == 401,
                f"status={status}",
            )

        # ── (d, part 2) operator token gets the page, and the page carries CSRF ──
        status, page = harness.request("GET", "/dashboard/", headers=harness.operator_headers())
        check("(d) GET /dashboard/ with operator token -> 200", status == 200, f"status={status}")
        match = re.search(r'X-CSRF-Token":\s*"([0-9a-f]{16,})', page)
        harness.csrf = match.group(1) if match else ""
        check("(d) CSRF token delivered to the page", bool(match), "no X-CSRF-Token in the page")

        # ── (b)+(c) forged label, real token: the queue shows the token identity ──
        thread, box = start_pending(harness, "smoke-agent", FAKE_LABEL)
        queue = wait_for_queue(harness, "smoke-agent")
        check("(c) asl issue-token token authenticates (reached approval queue)", queue is not None,
              "no queue entry for the verified agent within 45s")
        check("(b) forged X-ASL-Agent label ignored", queue is not None and FAKE_LABEL not in queue,
              f"queue mentions the label: {FAKE_LABEL}")

        # ── (e) while that approval is pending, the edge stays responsive ──
        started = time.perf_counter()
        status, _ = harness.request("GET", "/healthz", timeout=5)
        health_elapsed = time.perf_counter() - started
        check("(e) /healthz < 1s while approval pending", status == 200 and health_elapsed < 1.0,
              f"status={status} elapsed={health_elapsed:.3f}s")

        started = time.perf_counter()
        status, _ = harness.request(
            "POST", "/dashboard/kill", headers=harness.operator_headers(with_csrf=True)
        )
        kill_elapsed = time.perf_counter() - started
        check("(e) POST /dashboard/kill < 1s while approval pending",
              status == 200 and kill_elapsed < 1.0,
              f"status={status} elapsed={kill_elapsed:.3f}s")

        # The pulled kill switch aborts the waiting call -- proof the wait is live.
        thread.join(timeout=30)
        check("(e) pending call aborted by kill switch", bool(box),
              "worker thread never returned")
        check("(e) abort surfaces the halt, not an auth error",
              "Kill Switch" in box.get("text", "") or "halted" in box.get("text", ""),
              f"box={str(box)[:200]}")

        # ── (d, part 3) /resume restores, then approve and deny a live request ──
        status, text = harness.request("GET", "/dashboard/queue", headers=harness.operator_headers())
        check("(e) aborted request is withdrawn from the queue", "smoke-agent" not in text,
              f"queue still lists the abandoned request: {text[:200]}")

        status, _ = harness.request(
            "POST", "/dashboard/resume", headers=harness.operator_headers(with_csrf=True)
        )
        check("(d) POST /dashboard/resume with operator token -> 200", status == 200, f"status={status}")

        approve_thread, approve_box = start_pending(harness, "approve-agent", FAKE_LABEL)
        queue = wait_for_queue(harness, "approve-agent")
        req_id = find_request_id(queue, "approve-agent", "approve")
        status = 0
        if req_id:
            status, _ = harness.request(
                "POST", f"/dashboard/approve/{req_id}", headers=harness.operator_headers(with_csrf=True)
            )
        check("(d) POST /dashboard/approve/<id> -> 200", status == 200, f"status={status} id={req_id}")
        approve_thread.join(timeout=45)
        check("(c) approved call is served (token honoured end to end)",
              "mock_success_result" in approve_box.get("text", ""),
              f"box={str(approve_box)[:200]}")

        deny_thread, deny_box = start_pending(harness, "deny-agent", FAKE_LABEL)
        queue = wait_for_queue(harness, "deny-agent")
        deny_id = find_request_id(queue, "deny-agent", "deny")
        status = 0
        if deny_id:
            status, _ = harness.request(
                "POST", f"/dashboard/deny/{deny_id}", headers=harness.operator_headers(with_csrf=True)
            )
        check("(d) POST /dashboard/deny/<id> -> 200", status == 200, f"status={status} id={deny_id}")
        deny_thread.join(timeout=45)
        check("(d) denied call is refused to the agent",
              "denied" in deny_box.get("text", "").lower(),
              f"box={str(deny_box)[:200]}")

        # ── (g) the vault path, live ──
        status, granted_body = secret_call(harness, "secret-agent", GRANTED_KEY)
        granted = gateway_payload(granted_body)
        check("(g) granted secret call is served",
              status == 200 and granted.get("success") is True,
              f"status={status} body={granted_body[:200]}")
        check("(g) the placeholder was expanded (no literal reference ran)",
              "{{secret:" not in granted_body, f"body={granted_body[:200]}")
        check("(g) the spent secret is redacted from the result",
              smoke_secret not in granted_body and "[REDACTED" in granted_body,
              f"body={granted_body[:200]}")

        status, ungranted_body = secret_call(harness, "probe-agent", UNGRANTED_KEY)
        ungranted = gateway_payload(ungranted_body)
        check("(g) a key the policy does not grant is refused",
              status == 200 and ungranted.get("success") is False
              and ungranted.get("error") == "Secret injection failed",
              f"status={status} body={ungranted_body[:200]}")

        status, missing_body = secret_call(harness, "probe-agent", MISSING_KEY)
        missing = gateway_payload(missing_body)
        check("(g) a key that does not exist is refused",
              status == 200 and missing.get("error") == "Secret injection failed",
              f"status={status} body={missing_body[:200]}")
        check("(g) refused and missing are indistinguishable -- no vault enumeration",
              ungranted_body == missing_body,
              f"ungranted={ungranted_body[:160]} missing={missing_body[:160]}")
        check("(g) neither refusal names the key",
              UNGRANTED_KEY not in ungranted_body and MISSING_KEY not in missing_body,
              f"ungranted={ungranted_body[:160]}")
        check("(g) no refusal leaks a value",
              ungranted_secret not in ungranted_body and smoke_secret not in missing_body,
              "a vault value appeared in a refusal")
    finally:
        harness.stop_server()

    # ── (f) the chain this run wrote verifies, and stops verifying without its
    #    anchor. Run after the server is down so the file is complete and unlocked.
    state_dir = os.path.join(workdir, "state")
    log_path = os.path.join(state_dir, "asl_audit.jsonl")
    checkpoint_path = log_path + ".checkpoint"

    verdict, detail = audit_verdict(env)
    check("(f) the run's audit chain verifies", verdict == "OK", f"verdict={verdict} {detail}")

    if os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)
        verdict_no_cp, detail_no_cp = audit_verdict(env)
        check(
            "(f) verification FAILS with the checkpoint deleted",
            verdict_no_cp != "OK",
            f"verdict={verdict_no_cp} {detail_no_cp}",
        )
    else:
        check(
            "(f) verification FAILS with the checkpoint deleted",
            False,
            f"no checkpoint file at {checkpoint_path}",
        )

    # ── (g, part 2) what a granted call spent must not be recoverable from disk,
    #    and a gateway with no vault key must refuse a secret reference instead of
    #    running with a literal placeholder in its arguments.
    needles = {}
    for label, blob in leak_variants(smoke_secret).items():
        needles[f"granted:{label}"] = blob
    for label, blob in leak_variants(ungranted_secret).items():
        needles[f"ungranted:{label}"] = blob
    hits = find_in_state_dir(state_dir, needles)
    check(
        "(g) no vault value in any encoding appears anywhere in the state dir",
        not hits,
        f"found {sorted(set(hits))[:6]}",
    )

    keyless_env = dict(env)
    keyless_env.pop("ASL_VAULT_KEY", None)
    keyless = Harness(workdir, keyless_env)
    try:
        keyless.start_server()
        status, body = secret_call(keyless, "keyless-agent", GRANTED_KEY)
        keyless_payload = gateway_payload(body)
        check(
            "(g) a gateway with no vault key refuses a secret reference",
            status == 200 and keyless_payload.get("success") is False
            and keyless_payload.get("error") == "Secret injection failed",
            f"status={status} body={body[:200]}",
        )
        check(
            "(g) the keyless call never reached the tool",
            "{{secret:" not in body and "mock_success_result" not in body,
            f"body={body[:200]}",
        )
    finally:
        keyless.stop_server()

    print()
    if failures:
        print(f"G5 SMOKE FAILED ({len(failures)}): " + ", ".join(failures))
        return 1
    print("G5 SMOKE PASSED (a-g)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
