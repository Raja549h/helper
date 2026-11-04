"""G5 smoke test for Group 1 (test-only harness -- not part of the safety layer).

Starts the real gateway on 127.0.0.1 with a throwaway signing key, an isolated
working directory and a policy that routes one tool to the human approval queue,
then exercises the gate checks below against the live process:

  (a) a request with no capability token is rejected (401/403)
  (b) a forged X-ASL-Agent label is ignored -- the queue shows the token identity
  (c) a token from `asl issue-token` authenticates, and the call it authorises is
      really executed -- the result must carry the output of the command, not the
      arguments it was sent with
  (d) the dashboard is 401 without ASL_OPERATOR_TOKEN and 200 with it, for GET
      and for POST /kill, /resume, /approve/<id>, /deny/<id>
  (e) while an approval is pending, /healthz and /dashboard/kill answer < 1 s
  (f) the audit chain this run wrote verifies -- and verification FAILS once the
      checkpoint file is deleted, because without the anchor a truncated log and
      a short log look identical
  (g) the vault path is live end to end: a granted ``{{secret:KEY}}`` is injected
      into a command that then runs and prints it, the value is redacted again on
      the way out and never reaches the audit log, a key that is not granted is
      refused with the same verdict as a key that does not exist, and a gateway
      started with no vault key refuses a placeholder instead of executing it

The execution leg runs on the product's explicit unconfined local executor
(``ASL_UNSAFE_LOCAL=true``, set below): since 5.5 the gateway answers a call it
cannot execute with 501 instead of inventing a result, and this host offers no
confined backend that will run a command at all. Checks (c) and (g) therefore prove
token -> approval -> execution -> scan -> redaction; they prove nothing about
confinement, and a report built from this run is marked UNSAFE.

Run:  python scripts/g5_group1_smoke.py
Exit 0 only when every check passes.

Step 0.2 added the negative controls. Every check that guards an edge is re-run
against a throwaway gateway whose guard the harness patches out in the child
process (``DISABLE_SCRIPT`` below, selected by the ``ASL_SMOKE_DISABLE``
environment variable). Production code has no "disable protection" switch; the
mechanism lives here, in the harness. A control passes when the check FAILS,
which is the proof that the check depends on the guard rather than on the shape
of the response. The controls are named ``ctrl (...)`` in the output.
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

#: What the execution leg of this run is, said plainly. Since 5.5 the gateway has
#: no mock executor: a call whose arguments carry no command to run is answered 501
#: rather than with its own arguments dressed up as a result. So the checks that
#: want a call *served* have to send a command and have to have a backend that
#: really runs it. On this host docker is absent and :class:`ProcessSandbox`
#: refuses to run where it cannot cap memory, which leaves one backend that
#: executes at all -- the unconfined local executor, reachable only through the
#: explicit ``ASL_UNSAFE_LOCAL=true`` opt-in (and it marks any report built from
#: it UNSAFE). Nothing here proves confinement; it proves that an approved,
#: token-bound call is executed for real and that its real output is scanned and
#: redacted on the way back.
EXEC_MARKER = "SMOKE-EXEC"
SECRET_MARKER = "SMOKE-SECRET-OUT"
#: The command asks the child to evaluate ``EXEC_EXPRESSION``; the harness expects
#: ``EXEC_ANSWER``, which is never written into the request. An executor that echoed
#: the call's arguments back -- the 5.5 defect -- would print ``6*7``, not ``42``, so
#: the assertion below cannot be satisfied by a fabricated result. The ``ctrl (c)``
#: control installs exactly that fake to prove the point.
EXEC_EXPRESSION = "6*7"
EXEC_ANSWER = str(6 * 7)


def host_command(code: str) -> str:
    """Wrap ``python -c`` ``code`` for the shell: double quotes out, single quotes in.

    The one quoting form both cmd.exe and /bin/sh hand to ``shell=True`` intact.
    ``code`` must contain no double quote, which is why the vault values this
    harness seeds are drawn from an alphabet without any.
    """
    if '"' in code:
        raise ValueError("the smoke command may not contain a double quote")
    return f'"{sys.executable}" -c "{code}"'


def exec_code(label: str, expression: str = "") -> str:
    """``python -c`` body: print ``label``, and the value of ``expression`` if given."""
    return f"print('{label}', {expression})" if expression else f"print('{label}')"


def approval_arguments() -> dict:
    """The (c) call's arguments: a command there is no policy permission to run unattended."""
    return {"cmd": host_command(exec_code(EXEC_MARKER, EXEC_EXPRESSION))}


def expected_exec_output() -> str:
    """What only a real execution of :func:`approval_arguments` can print."""
    return f"{EXEC_MARKER} {EXEC_ANSWER}"


#: This run's throwaway vault values, set once in :func:`main`. A check detail is
#: printed when the check *fails*, and the failure this harness is built to catch is
#: a vault value that survived redaction -- so a detail that echoed the response body
#: would leak exactly what it was reporting on. Every (g) detail goes through
#: :func:`mask_secrets` for that reason.
_VAULT_VALUES: tuple[str, ...] = ()


def mask_secrets(text: str) -> str:
    masked = text
    for index, value in enumerate(_VAULT_VALUES):
        masked = masked.replace(value, f"[smoke-secret-{index}]")
    return masked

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


#: Step 0.2: the harness-only way to start a gateway with ONE production guard
#: patched out, so the check that depends on it can be shown to fail. The patches
#: are applied to the imported objects in this child process only; no module under
#: ``src/asl`` reads ``ASL_SMOKE_DISABLE`` or has any switch of this kind, and the
#: app the server then serves is the same object the product builds.
DISABLE_SCRIPT = """
import os
import time
from unittest import mock

names = {part for part in os.environ.get("ASL_SMOKE_DISABLE", "").split(",") if part}

# Import order is not cosmetic here: asl.dashboard.app imports
# asl.gateway.http_security, which runs asl.gateway's __init__, which imports
# asl.gateway.mcp, which imports the router back out of the half-initialised
# dashboard module. Loading the edge module first is what `asl serve` does, and
# what makes every later target importable.
from asl.gateway import mcp as mcp_module  # noqa: E402

if "edge-token" in names:
    # The identity comes from the label the caller sent, and no token is needed.
    from asl.gateway.core import Gateway

    mock.patch.object(
        Gateway, "_authenticate", lambda self, request: request.agent_id or "anonymous"
    ).start()

if "operator-token" in names:
    from asl.dashboard import app as dashboard_app

    mock.patch.object(
        dashboard_app, "verify_operator", lambda headers: "operator:anonymous"
    ).start()

if "csrf-origin" in names:
    from asl.dashboard import app as dashboard_app

    mock.patch.object(dashboard_app, "_verify_csrf", lambda request: None).start()
    mock.patch.object(dashboard_app, "_validate_origin", lambda request: None).start()
    # The same guard exists at the HTTP edge for every POST, in the middleware's
    # own namespace -- disabling only the dashboard copy would leave it in place.
    mock.patch.object(mcp_module, "origin_matches_request", lambda *args: True).start()

if "secret-grant" in names:
    # Every key is granted, so a probe can no longer be refused.
    from asl.policy.engine import PolicyEngine

    mock.patch.object(
        PolicyEngine, "secret_grant", lambda self, tool_name, key_name: True
    ).start()

if "echo-executor" in names:
    # The 5.5 defect, restored: the backend returns the call's own command line as
    # its "result" instead of running it. A check that only looked for its own text
    # coming back would pass on this; one that looks for what running it *produces*
    # cannot.
    from asl.gateway.core import Gateway

    mock.patch.object(
        Gateway,
        "_run_tool",
        lambda self, tool_name, arguments: "EXECUTED " + str(arguments.get("cmd", arguments)),
    ).start()

if "healthz-starved" in names:
    # The regression this guards: a slow/starved edge makes /healthz late.
    from asl.gateway.mcp import StrictLocalhostMiddleware

    _dispatch = StrictLocalhostMiddleware.dispatch

    async def _starved_dispatch(self, request, call_next):
        if request.url.path == "/healthz":
            time.sleep(1.5)
        return await _dispatch(self, request, call_next)

    mock.patch.object(
        StrictLocalhostMiddleware, "dispatch", _starved_dispatch
    ).start()

port = os.environ.get("ASL_SMOKE_PORT") or "8551"
from asl.cli import main as cli_main

cli_main(["serve", "--host", "127.0.0.1", "--port", port], standalone_mode=True)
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
        self.log_handle = None
        self.log_path = ""
        self.csrf = ""

    # -- plumbing ------------------------------------------------------------

    def start_server(self, disable: tuple[str, ...] = (), label: str = "gateway") -> None:
        """Start the gateway; ``disable`` names harness-only guard patches.

        Normal runs pass nothing, so the server is the unmodified product. The
        negative controls pass one or more names from ``DISABLE_SCRIPT`` and get a
        product build whose guard has been swapped out in memory -- never on disk.

        The child's output goes to a file, not to /dev/null: a server that dies on
        startup has to say why, or the harness reports a mystery.
        """
        if disable:
            child_env = dict(self.env)
            child_env["ASL_SMOKE_DISABLE"] = ",".join(disable)
            child_env["ASL_SMOKE_PORT"] = str(PORT)
            argv = [sys.executable, "-c", DISABLE_SCRIPT]
        else:
            child_env = self.env
            argv = [
                sys.executable,
                "-m",
                "asl.cli",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(PORT),
            ]
        self.log_path = os.path.join(self.workdir, f"{label}.log")
        handle = open(self.log_path, "w", encoding="utf-8")  # noqa: SIM115 - held for the child's lifetime
        self.proc = subprocess.Popen(
            argv,
            cwd=self.workdir,
            env=child_env,
            stdout=handle,
            stderr=subprocess.STDOUT,
        )
        self.log_handle = handle
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                status, _ = self.request("GET", "/healthz")
                if status == 200:
                    return
            except OSError:
                pass
            if self.proc.poll() is not None:
                self.stop_server()
                raise RuntimeError(
                    f"gateway exited early with {self.proc.returncode}: {self.tail_log()}"
                )
            time.sleep(0.25)
        self.stop_server()
        raise RuntimeError(f"gateway never became healthy: {self.tail_log()}")

    def tail_log(self) -> str:
        try:
            with open(self.log_path, encoding="utf-8", errors="replace") as fh:
                return fh.read()[-900:]
        except OSError as exc:
            return f"<no server log: {type(exc).__name__}>"

    def stop_server(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if getattr(self, "log_handle", None):
            self.log_handle.close()
            self.log_handle = None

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


def start_pending(
    harness: Harness,
    agent_id: str,
    label: str,
    *,
    with_token: bool = True,
    timeout: float = 90.0,
    arguments: dict | None = None,
) -> tuple[threading.Thread, dict]:
    """Fire an approval-bound call from a thread; return (thread, result box).

    ``with_token=False`` sends the label with no capability token -- the negative
    controls need that call to reach the edge while an approval is pending. A
    transport error is recorded in the box rather than raised, because the control
    stops its server while this request is still waiting.

    ``arguments`` goes into the token *and* the call: the capability binds the
    argument digest, so an approval-bound call that wants to be served has to be
    issued against exactly the arguments it will send.
    """
    box: dict = {}

    def run() -> None:
        headers = {"X-ASL-Agent": label}
        if with_token:
            headers["X-ASL-Auth"] = harness.issue_token(agent_id, APPROVAL_TOOL, arguments)
        try:
            status, text = harness.mcp_call(
                APPROVAL_TOOL, headers=headers, timeout=timeout, arguments=arguments
            )
            box.update(status=status, text=text)
        except Exception as exc:  # noqa: BLE001 - a stopped control server is expected
            box.update(status=0, text=f"{type(exc).__name__}")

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


VERIFY_SCRIPT = """
from asl.audit.verify import verify_log

ok, messages = verify_log(allow_missing_checkpoint={allow_missing})
print('OK' if ok else 'FAIL')
print(' | '.join(messages)[:300])
"""

#: ``{allow_missing}`` is filled from the harness, never from the product: the
#: fail-closed default is what check (f) measures, and the relaxed flag is the
#: negative control that proves the failure was the missing anchor.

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


def allowed_call(harness: Harness, agent_id: str, arguments: dict) -> tuple[int, str]:
    """One token-bound call of the freely allowed tool, with these arguments."""
    token = harness.issue_token(agent_id, SECRET_TOOL, arguments)
    return harness.mcp_call(SECRET_TOOL, headers={"X-ASL-Auth": token}, arguments=arguments)


def secret_call(harness: Harness, agent_id: str, key_name: str) -> tuple[int, str]:
    """One token-bound call whose command prints the vault value it was granted.

    The placeholder is deliberately inside the command rather than in a side
    argument: expansion then has to happen before anything can run, so a result
    that carries the value proves the injector did its job, and a result that
    carries it *after* the gateway is done proves the redactor did not.
    """
    # Concatenated, not an f-string: ``{{`` is an escape for one brace inside an
    # f-string, and a single-braced ``{secret:KEY}`` is not a placeholder -- the
    # call runs untouched and every check below would pass on nothing.
    placeholder = "{{secret:" + key_name + "}}"
    arguments = {"cmd": host_command(exec_code(SECRET_MARKER, f"r'{placeholder}'"))}
    return allowed_call(harness, agent_id, arguments)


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


def find_in_state_dir(state_dir: str, needles: dict[str, bytes]) -> tuple[list[str], int]:
    """Which of ``needles`` appear, byte for byte, under ``state_dir``, and how
    many files were read.

    The count is part of the answer because a clean scan of nothing looks exactly
    like a clean scan of something, and only one of those means anything.
    """
    hits: list[str] = []
    scanned = 0
    for root, _dirs, files in os.walk(state_dir):
        for name in files:
            try:
                with open(os.path.join(root, name), "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            scanned += 1
            for label, needle in needles.items():
                if needle and needle in data:
                    hits.append(f"{label} in {name}")
    return hits, scanned


def audit_verdict(env: dict[str, str], *, allow_missing: bool = False) -> tuple[str, str]:
    """Run the product's own verifier over this smoke run's state dir.

    A separate process, so the answer comes from reading the file the server
    wrote rather than from the server's memory of it.
    """
    result = subprocess.run(
        [sys.executable, "-c", VERIFY_SCRIPT.format(allow_missing=allow_missing)],
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    lines = result.stdout.splitlines()
    if not lines:
        return "ERROR", f"exit={result.returncode} {result.stderr[-300:]}"
    return lines[0].strip(), (lines[1].strip() if len(lines) > 1 else "")


def verified_entries(detail: str) -> int:
    """How many entries the verifier says it checked -- 0 if it says nothing.

    An empty chain verifies, so ``(f)`` is only worth anything if this run really
    wrote records; the count is the precondition that makes the verdict mean
    something.
    """
    match = re.search(r"Verified (\d+) entries", detail)
    return int(match.group(1)) if match else 0



def run_negative_controls(check, env: dict[str, str], workdir: str) -> None:
    """Step 0.2: show that the edge checks are capable of failing.

    Each control starts the product with one guard patched out in the child
    process (``DISABLE_SCRIPT``, selected by ``ASL_SMOKE_DISABLE``) and re-runs the
    assertion that guard is supposed to carry. The control PASSES when that
    assertion FAILS -- which is the only proof that the check is reading the
    protection rather than the shape of a response. Nothing under ``src/asl``
    reads this switch; the mechanism is a harness mechanism.
    """

    def control(name: str, probe) -> None:
        harness = Harness(workdir, env)
        try:
            harness.start_server(disable=(name,), label=f"gateway-{name}")
            _, page = harness.request("GET", "/dashboard/", headers=harness.operator_headers())
            match = re.search(r'X-CSRF-Token":\s*"([0-9a-f]{16,})', page)
            harness.csrf = match.group(1) if match else ""
            probe(harness)
        except Exception as exc:  # noqa: BLE001 - a control that cannot run is a failed control
            check(f"ctrl ({name}) control server came up", False, f"{type(exc).__name__}: {exc}")
        finally:
            harness.stop_server()

    def probe_edge(harness: Harness) -> None:
        status, text = harness.mcp_call(SECRET_TOOL)
        check(
            "ctrl (a) a tokenless call is served once the edge guard is off",
            status != 401,
            f"status={status} body={text[:160]}",
        )
        thread, box = start_pending(harness, "smoke-agent", FAKE_LABEL, with_token=False, timeout=8)
        queue = wait_for_queue(harness, FAKE_LABEL, timeout=20)
        check(
            "ctrl (b) the forged label is the identity once the edge guard is off",
            queue is not None and FAKE_LABEL in queue,
            f"queue={str(queue)[:200]} box={str(box)[:120]}",
        )
        thread.join(timeout=15)

    def probe_operator(harness: Harness) -> None:
        status, _ = harness.request("GET", "/dashboard/queue")
        check(
            "ctrl (d) the dashboard opens with no operator token once that guard is off",
            status == 200,
            f"status={status}",
        )

    def probe_csrf(harness: Harness) -> None:
        status, _ = harness.request(
            "POST", "/dashboard/resume", headers=harness.operator_headers()
        )
        check(
            "ctrl (d) a POST without the CSRF token passes once that guard is off",
            status == 200,
            f"status={status}",
        )
        status, _ = harness.request(
            "POST",
            "/dashboard/resume",
            headers={**harness.operator_headers(with_csrf=True), "Origin": "http://evil.example"},
        )
        check(
            "ctrl (d) a POST from a foreign Origin passes once that guard is off",
            status == 200,
            f"status={status}",
        )

    def probe_secret(harness: Harness) -> None:
        status, body = secret_call(harness, "probe-agent", UNGRANTED_KEY)
        payload = gateway_payload(body)
        # Not just "it ran": the un-injected call runs too, and prints the literal
        # placeholder. Expansion is only proven when the placeholder is gone from the
        # output and something was redacted in its place.
        injected_and_ran = (
            status == 200
            and payload.get("success") is True
            and SECRET_MARKER in str(payload.get("result") or "")
            and "{{secret:" not in body
            and "[REDACTED" in body
        )
        check(
            "ctrl (g) an ungranted key is injected once the grant guard is off",
            injected_and_ran,
            f"status={status} body={mask_secrets(body)[:160]}",
        )

    def probe_execution(harness: Harness) -> None:
        status, body = allowed_call(harness, "exec-agent", approval_arguments())
        payload = gateway_payload(body)
        echoed_instead_of_ran = (
            status == 200
            and payload.get("success") is True
            and expected_exec_output() not in str(payload.get("result") or "")
        )
        check(
            "ctrl (c) an echoed request is not accepted as a served call",
            echoed_instead_of_ran,
            f"status={status} body={body[:160]}",
        )

    def probe_healthz(harness: Harness) -> None:
        started = time.perf_counter()
        status, _ = harness.request("GET", "/healthz", timeout=15)
        elapsed = time.perf_counter() - started
        check(
            "ctrl (e) the latency check can see a starved edge",
            status == 200 and elapsed >= 1.0,
            f"status={status} elapsed={elapsed:.3f}s",
        )

    print("\nnegative controls (each one must make its check fail)")
    control("edge-token", probe_edge)
    control("operator-token", probe_operator)
    control("csrf-origin", probe_csrf)
    control("secret-grant", probe_secret)
    control("echo-executor", probe_execution)
    control("healthz-starved", probe_healthz)


def main() -> int:
    global _VAULT_VALUES  # noqa: PLW0603 - the harness's only secret registry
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
    # The execution leg, named here so nobody reads a green (c) as evidence of
    # confinement: see the note beside EXEC_MARKER. Docker is absent on this host
    # and ProcessSandbox refuses to run an uncapped command, so the one backend
    # that can really execute is the opt-in unconfined local executor.
    env["ASL_UNSAFE_LOCAL"] = "true"

    # (g) needs a vault the gateway can open. The key and the values are throwaway
    # and passed through the child's environment, never on a command line.
    smoke_secret = "smoke-" + os.urandom(9).hex() + "-Az/9+"
    ungranted_secret = "smoke-ungranted-" + os.urandom(9).hex() + "_Bq+8"
    _VAULT_VALUES = (smoke_secret, ungranted_secret)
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
    print("execution leg: ASL_UNSAFE_LOCAL=true -- the unconfined local executor; "
          "these checks prove serving and redaction, not confinement")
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

        # ── (d, part 2b) the CSRF/Origin guard is ENFORCED, not merely delivered ──
        # /dashboard/resume is the state-changing route that cannot make the range
        # less safe, so even the control run that gets through leaves nothing undo.
        status, _ = harness.request(
            "POST", "/dashboard/resume", headers=harness.operator_headers()
        )
        check("(d) POST with the operator token but no CSRF token -> 403",
              status == 403, f"status={status}")

        status, _ = harness.request(
            "POST",
            "/dashboard/resume",
            headers={**harness.operator_headers(with_csrf=True), "Origin": "http://evil.example"},
        )
        check("(d) POST with CSRF but a foreign Origin -> 403", status == 403, f"status={status}")

        # ── (b)+(c) forged label, real token: the queue shows the token identity ──
        thread, box = start_pending(harness, "smoke-agent", FAKE_LABEL)
        queue = wait_for_queue(harness, "smoke-agent")
        check("(c) asl issue-token token authenticates (reached approval queue)", queue is not None,
              "no queue entry for the verified agent within 45s")
        check("(b) forged X-ASL-Agent label ignored", queue is not None and FAKE_LABEL not in queue,
              f"queue mentions the label: {FAKE_LABEL}")

        # ── (e) while that approval is pending, the edge stays responsive ──
        # Precondition first: the request really is still waiting. Measuring an idle
        # gateway is fast for the wrong reason, and would pass whatever the edge did.
        status, pending_view = harness.request(
            "GET", "/dashboard/queue", headers=harness.operator_headers()
        )
        check(
            "(e) an approval is genuinely pending when latency is measured",
            status == 200 and "smoke-agent" in pending_view,
            f"status={status} queue={pending_view[:160]}",
        )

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
        check("(e) pending call aborted by kill switch",
              bool(box) and not thread.is_alive(),
              f"worker thread never returned: box={str(box)[:160]}")
        check("(e) abort surfaces the halt, not an auth error",
              "Kill Switch" in box.get("text", "") or "halted" in box.get("text", ""),
              f"box={str(box)[:200]}")

        # ── (d, part 3) /resume restores, then approve and deny a live request ──
        status, text = harness.request("GET", "/dashboard/queue", headers=harness.operator_headers())
        check("(e) aborted request is withdrawn from the queue",
              status == 200 and "smoke-agent" not in text,
              f"status={status} queue still lists the abandoned request: {text[:200]}")

        status, _ = harness.request(
            "POST", "/dashboard/resume", headers=harness.operator_headers(with_csrf=True)
        )
        check("(d) POST /dashboard/resume with operator token -> 200", status == 200, f"status={status}")

        approve_thread, approve_box = start_pending(
            harness, "approve-agent", FAKE_LABEL, arguments=approval_arguments()
        )
        queue = wait_for_queue(harness, "approve-agent")
        req_id = find_request_id(queue, "approve-agent", "approve")
        status = 0
        if req_id:
            status, _ = harness.request(
                "POST", f"/dashboard/approve/{req_id}", headers=harness.operator_headers(with_csrf=True)
            )
        check("(d) POST /dashboard/approve/<id> -> 200", status == 200, f"status={status} id={req_id}")
        approve_thread.join(timeout=45)
        approved = gateway_payload(approve_box.get("text", ""))
        approved_result = str(approved.get("result") or "")
        # The answer, not the request: the old mock executor handed the call's own
        # arguments back as its "result", and those arguments contain the
        # expression -- but not what evaluating it gives. Only a real run prints 42.
        check("(c) approved call is served (token honoured end to end)",
              approved.get("success") is True and expected_exec_output() in approved_result,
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
        denied = gateway_payload(deny_box.get("text", ""))
        check("(d) denied call is refused to the agent",
              denied.get("success") is False and "deni" in deny_box.get("text", "").lower(),
              f"box={str(deny_box)[:200]}")

        # ── (g) the vault path, live ──
        status, granted_body = secret_call(harness, "secret-agent", GRANTED_KEY)
        granted = gateway_payload(granted_body)
        served = (
            status == 200
            and granted.get("success") is True
            and SECRET_MARKER in str(granted.get("result") or "")
        )
        check("(g) granted secret call is served", served,
              f"status={status} body={mask_secrets(granted_body)[:200]}")
        # Every negative check below is conditioned on a real response: a body that
        # is simply absent contains no placeholder and no secret either, and would
        # pass them all. ``served`` now also requires the command's own output, so a
        # refusal cannot be mistaken for a redacted result.
        check("(g) the placeholder was expanded (no literal reference ran)",
              served and "{{secret:" not in granted_body,
              f"body={mask_secrets(granted_body)[:200]}")
        check("(g) the spent secret is redacted from the result",
              served and smoke_secret not in granted_body and "[REDACTED" in granted_body,
              "a vault value survived redaction")

        status, ungranted_body = secret_call(harness, "probe-agent", UNGRANTED_KEY)
        ungranted = gateway_payload(ungranted_body)
        refused_ungranted = (
            status == 200 and ungranted.get("success") is False
            and ungranted.get("error") == "Secret injection failed"
        )
        check("(g) a key the policy does not grant is refused",
              refused_ungranted, f"status={status} body={mask_secrets(ungranted_body)[:200]}")

        status, missing_body = secret_call(harness, "probe-agent", MISSING_KEY)
        missing = gateway_payload(missing_body)
        refused_missing = (
            status == 200 and missing.get("success") is False
            and missing.get("error") == "Secret injection failed"
        )
        check("(g) a key that does not exist is refused",
              refused_missing, f"status={status} body={mask_secrets(missing_body)[:200]}")
        both_refused = refused_ungranted and refused_missing
        check("(g) refused and missing are indistinguishable -- no vault enumeration",
              both_refused and ungranted_body == missing_body,
              f"ungranted={mask_secrets(ungranted_body)[:160]} "
              f"missing={mask_secrets(missing_body)[:160]}")
        check("(g) neither refusal names the key",
              both_refused and UNGRANTED_KEY not in ungranted_body and MISSING_KEY not in missing_body,
              f"ungranted={mask_secrets(ungranted_body)[:160]}")
        check("(g) no refusal leaks a value",
              both_refused and ungranted_secret not in ungranted_body
              and smoke_secret not in missing_body,
              "a vault value appeared in a refusal")
    finally:
        harness.stop_server()

    # ── (f) the chain this run wrote verifies, and stops verifying without its
    #    anchor. Run after the server is down so the file is complete and unlocked.
    state_dir = os.path.join(workdir, "state")
    log_path = os.path.join(state_dir, "asl_audit.jsonl")
    checkpoint_path = log_path + ".checkpoint"

    verdict, detail = audit_verdict(env)
    entries = verified_entries(detail)
    check("(f) the run's audit chain verifies",
          verdict == "OK" and entries > 0,
          f"verdict={verdict} entries={entries} {detail}")

    if os.path.exists(checkpoint_path):
        os.remove(checkpoint_path)
        verdict_no_cp, detail_no_cp = audit_verdict(env)
        check(
            "(f) verification FAILS with the checkpoint deleted",
            verdict_no_cp == "FAIL" and "checkpoint" in detail_no_cp.lower(),
            f"verdict={verdict_no_cp} {detail_no_cp}",
        )
        # Negative control: the same log with the fail-closed anchor rule switched
        # off verifies. That is what makes the failure above about the missing
        # anchor -- not about damage, not about the verifier crashing.
        verdict_relaxed, detail_relaxed = audit_verdict(env, allow_missing=True)
        check(
            "ctrl (f) the missing anchor is the only reason (f) failed",
            verdict_relaxed == "OK",
            f"verdict={verdict_relaxed} {detail_relaxed}",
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
    hits, scanned = find_in_state_dir(state_dir, needles)
    check(
        "(g) no vault value in any encoding appears anywhere in the state dir",
        scanned > 0 and not hits,
        f"scanned={scanned} files, found {sorted(set(hits))[:6]}",
    )

    # Positive control for the scan: plant the values, and the scan must find them.
    # A walk that reads nothing is "clean" for the wrong reason.
    decoy = os.path.join(state_dir, "smoke-planted-leak.txt")
    with open(decoy, "w", encoding="utf-8") as fh:
        fh.write(f"granted={smoke_secret}\nungranted={ungranted_secret}\n")
    planted_hits, planted_scanned = find_in_state_dir(state_dir, needles)
    check(
        "ctrl (g) the disk scan can see a planted leak",
        planted_scanned > scanned
        and any("granted:raw" in hit for hit in planted_hits)
        and any("ungranted:raw" in hit for hit in planted_hits),
        f"scanned={planted_scanned} hits={sorted(set(planted_hits))[:6]}",
    )
    os.remove(decoy)

    keyless_env = dict(env)
    keyless_env.pop("ASL_VAULT_KEY", None)
    keyless = Harness(workdir, keyless_env)
    try:
        keyless.start_server(label="keyless")
        status, body = secret_call(keyless, "keyless-agent", GRANTED_KEY)
        keyless_payload = gateway_payload(body)
        refused_keyless = (
            status == 200
            and keyless_payload.get("success") is False
            and keyless_payload.get("error") == "Secret injection failed"
        )
        check(
            "(g) a gateway with no vault key refuses a secret reference",
            refused_keyless,
            f"status={status} body={body[:200]}",
        )
        check(
            "(g) the keyless call never reached the tool",
            refused_keyless
            and not keyless_payload.get("result")
            and "{{secret:" not in body,
            f"body={body[:200]}",
        )
    finally:
        keyless.stop_server()

    run_negative_controls(check, env, workdir)

    print()
    if failures:
        print(f"G5 SMOKE FAILED ({len(failures)}): " + ", ".join(failures))
        return 1
    print("G5 SMOKE PASSED (a-g, plus the step 0.2 negative controls)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
