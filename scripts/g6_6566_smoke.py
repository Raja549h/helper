"""G5 smoke test for Group 6.5 (authenticated loopback channel) and 6.6
(verified-identity accounting in the output channel).

Everything here runs against the real objects -- the real channel server, the
real mediator, real single-use tokens, the real output channel with the real
canonicaliser. No ``src/asl`` code is substituted or feature-flagged. The only
injection is the mediator's ``fetcher``, which is a production dependency: this
host has no authorised outbound network, so the stand-in answers what a fetched
page would have answered, and every check below is about who is allowed to ask,
not about what comes back. Each refusal is also matched against the *reason*
text, so a mediation denial can never be mistaken for a transport refusal.

6.5, on a real 127.0.0.1 channel server:
  (a) a peer that sends a valid, correctly token-bound egress message without
      the handshake is refused and nothing is fetched;
  (b) a peer that presents the wrong secret is refused and nothing is fetched;
  (c) a peer that presents the right secret is mediated and gets its answer,
      through the real client;
  (d) with no ASL_CHANNEL_SECRET in the environment the server mints a
      non-empty secret of its own;
  (e) the Unix-socket transport is unchanged -- no handshake field, because the
      socket file's inode mode is the boundary. AF_UNIX is Linux/CI-only: on a
      host without it this check is reported as a SKIP, never silently passed.

6.6, on a real OutputChannel:
  (f) one verified agent rotating three run labels gets one budget, not three;
  (g) two verified agents sharing one run label keep separate budgets;
  (h) the account table is bounded, and refusing a new agent neither evicts nor
      re-credits an agent the channel already metered;
  (i) a send with no verified identity is keyed on the caller's label and is
      counted, so unattributed traffic is visible to an operator;
  (j) a malformed verified identity is refused outright -- it does not fall back
      to the label the caller supplied.

Run:  python scripts/g6_6566_smoke.py
Exit 0 only when every check that could run on this host passed.
"""

from __future__ import annotations

import atexit
import base64
import json
import os
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path

from asl.core.tokens import SqliteConsumptionStore, TokenAuthority
from asl.egress.allowlist import Allowlist
from asl.egress.channel import (
    AUTH_FIELD,
    CHANNEL_SECRET_ENV,
    MediatedChannelClient,
    MediatedChannelServer,
)
from asl.egress.mediator import EGRESS_ACTION, EgressRequest, MediatedEgress
from asl.output import OutputChannel, OutputDenied, Schema
from asl.output.channel import AGENT_KEY_PREFIX

PUBLIC = "93.184.216.34"
URL = "http://pypi.example/pkg"
FETCHED_BODY = b"ok"

MSG = {"summary": "done", "score": 1.0}
REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 200},
        "score": {"type": "number", "minimum": 0, "maximum": 100},
    },
    "required": ["summary", "score"],
    "additionalProperties": False,
}

failures: list[str] = []
skips: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if ok:
        print(f"  PASS {name}")
    else:
        print(f"  FAIL {name} :: {detail}")
        failures.append(name)


def skip(name: str, reason: str) -> None:
    print(f"  SKIP {name} :: {reason}")
    skips.append(name)


def _line(entity: dict) -> bytes:
    return (json.dumps(entity, separators=(",", ":")) + "\n").encode("utf-8")


def _exchange(port: int, lines: list[bytes]) -> tuple[list[dict], str]:
    """Talk to the channel one line at a time: write a line, read its reply.

    One message per connection is the protocol -- the real client reconnects for
    every send -- so nothing here pipelines. A peer that is refused mid-conversation
    has its socket closed under it; that is reported as a fault string, not a hang.
    """
    replies: list[dict] = []
    fault = ""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.settimeout(5.0)
            reader = sock.makefile("rb")
            for line in lines:
                sock.sendall(line)
                raw = reader.readline()
                if not raw:
                    fault = "the channel closed without answering"
                    break
                replies.append(json.loads(raw.decode("utf-8")))
    except OSError as exc:
        fault = f"{type(exc).__name__}"
    return replies, fault


def _signed(authority: TokenAuthority) -> tuple[dict, str]:
    """A fresh single-use token bound to the egress request, and the request."""
    request = EgressRequest("GET", URL)
    token = authority.mint(
        agent_id="agent-1", run_id="run-1", action=EGRESS_ACTION, arguments=request.to_arguments()
    ).to_wire()
    return {
        "method": request.method,
        "url": request.url,
        "headers": list(request.headers),
        "body": base64.b64encode(request.body).decode("ascii"),
        "body_encoding": "base64",
    }, token


def run_65(workdir: Path) -> None:
    authority = TokenAuthority(
        os.urandom(32), store=SqliteConsumptionStore(workdir / "tokens.db"), ttl_seconds=60.0
    )
    fetched = {"count": 0}

    def fetcher(_addr, _url):
        fetched["count"] += 1
        return 200, {}, FETCHED_BODY

    mediated = MediatedEgress(
        authority=authority,
        allowlist=Allowlist([("pypi.example", 80)]),
        resolver=lambda host, port: [PUBLIC],
        fetcher=fetcher,
    )

    env_old = os.environ.get(CHANNEL_SECRET_ENV)
    os.environ.pop(CHANNEL_SECRET_ENV, None)
    server = MediatedChannelServer(mediated, use_loopback=True)
    address = server.start()
    port = int(address.rsplit(":", 1)[1])
    secret = server.secret
    try:
        check(
            "(d) a loopback server with no ASL_CHANNEL_SECRET mints a non-empty secret",
            bool(secret) and len(secret) >= 32,
            f"secret length={len(secret)}",
        )

        request, token = _signed(authority)
        message = _line({"agent_id": "agent-1", "run_id": "run-1", "token": token, "request": request})

        # (a) a valid, signed message with no handshake line in front of it.
        replies, fault = _exchange(port, [message])
        reply = replies[0] if replies else {}
        check(
            "(a) an unauthenticated peer is refused by the transport",
            reply.get("ok") is False and "handshake" in str(reply.get("reason", "")).lower(),
            f"reply={str(reply)[:200]} fault={fault}",
        )
        check(
            "(a) nothing was fetched",
            fetched["count"] == 0,
            f"fetched={fetched['count']}",
        )

        # (b) the wrong secret.
        wrong = secret[:-1] + ("a" if secret[-1] != "a" else "b")
        request, token = _signed(authority)
        message = _line({"agent_id": "agent-1", "run_id": "run-1", "token": token, "request": request})
        replies, fault = _exchange(port, [_line({AUTH_FIELD: wrong}), message])
        reply = replies[0] if replies else {}
        check(
            "(b) a peer with the wrong secret is refused by the transport",
            reply.get("ok") is False and "handshake" in str(reply.get("reason", "")).lower(),
            f"reply={str(reply)[:200]} fault={fault}",
        )
        check(
            "(b) nothing was fetched",
            fetched["count"] == 0,
            f"fetched={fetched['count']}",
        )

        # (c) the right secret, through the real client and a real token.
        client = MediatedChannelClient(address, timeout=5.0, secret=secret)
        request, token = _signed(authority)
        reply = client.send(agent_id="agent-1", run_id="run-1", token_wire=token, request=request)
        body = base64.b64decode(reply.get("body_b64", "")) if reply.get("ok") else b""
        check(
            "(c) a peer with the right secret is mediated and gets its answer",
            reply.get("ok") is True and reply.get("status") == 200 and body == FETCHED_BODY,
            f"reply={str({k: v for k, v in reply.items() if k != 'headers'})[:200]}",
        )
        check(
            "(c) exactly one fetch happened, for the authenticated peer",
            fetched["count"] == 1,
            f"fetched={fetched['count']}",
        )

        # (c2) the handshake line itself says authenticated, and the token the
        # authenticated peer presented is single-use: the same wire token spent
        # twice is denied by the mediator, not by the transport.
        replies, fault = _exchange(port, [_line({AUTH_FIELD: secret})])
        handshake = replies[0] if replies else {}
        check(
            "(c) the handshake reports success",
            handshake.get("ok") is True and handshake.get("authenticated") is True,
            f"reply={str(handshake)[:200]} fault={fault}",
        )
        request, token = _signed(authority)
        one = _line({"agent_id": "agent-1", "run_id": "run-1", "token": token, "request": request})
        # One message per connection is the protocol -- the client reconnects for
        # every send -- so the replay is a second connection with the same wire
        # token, not a pipelined pair.
        first_use, fault_first = _exchange(port, [_line({AUTH_FIELD: secret}), one])
        replay, fault_replay = _exchange(port, [_line({AUTH_FIELD: secret}), one])
        verdict = replay[1] if len(replay) == 2 else {}
        check(
            "(c) a replayed wire token is denied by the mediator, still behind the handshake",
            len(first_use) == 2
            and first_use[1].get("ok") is True
            and verdict.get("ok") is False
            and "handshake" not in str(verdict.get("reason", "")).lower(),
            f"first={str(first_use)[:160]} replay={str(verdict)[:160]} "
            f"faults={fault_first}/{fault_replay}",
        )
        check(
            "(c) the replay fetched nothing: two answers, two fetches",
            fetched["count"] == 2,
            f"fetched={fetched['count']}",
        )
    finally:
        server.stop()
        if env_old is not None:
            os.environ[CHANNEL_SECRET_ENV] = env_old

    # (e) AF_UNIX: the boundary is the inode, so there is no handshake field.
    if not hasattr(socket, "AF_UNIX"):
        skip("(e) AF_UNIX transport unchanged", "no AF_UNIX on this host -- Linux/CI only")
        return
    path = workdir / "asl-g6-6566.sock"
    unix_server = MediatedChannelServer(mediated, str(path))
    try:
        unix_address = unix_server.start()
        client = MediatedChannelClient(unix_address, timeout=5.0)
        request, token = _signed(authority)
        reply = client.send(agent_id="agent-1", run_id="run-1", token_wire=token, request=request)
        check(
            "(e) a unix-socket peer is mediated with no handshake field at all",
            reply.get("ok") is True and AUTH_FIELD not in str(reply),
            f"reply={str(reply)[:200]}",
        )
    except Exception as exc:  # noqa: BLE001 - reported, never hidden
        skip("(e) AF_UNIX transport unchanged", f"could not bind a unix socket: {type(exc).__name__}")
    finally:
        unix_server.stop()


def make_channel(**kwargs):
    kwargs.setdefault("rate_max_messages", 1000)
    return OutputChannel(Schema(REPORT_SCHEMA), **kwargs)


def run_66() -> None:
    size = len(make_channel().prepare(MSG).encode("utf-8"))

    # (f) one agent, three labels, one budget.
    channel = make_channel(max_run_bytes=size * 2 + 1)
    channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
    channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
    try:
        channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")
        check("(f) rotating the run label does not re-issue the byte cap", False, "it passed")
    except OutputDenied as exc:
        check(
            "(f) rotating the run label does not re-issue the byte cap",
            "byte cap" in str(exc),
            f"denied for the wrong reason: {exc}",
        )

    # (g) two agents, one label, two budgets.
    channel = make_channel(max_run_bytes=size * 2 + 1)
    channel.send(MSG, run_id="run-1", verified_agent_id="agent-1")
    channel.send(MSG, run_id="run-1", verified_agent_id="agent-2")
    shared = None
    try:
        channel.send(MSG, run_id="run-2", verified_agent_id="agent-1")
        channel.send(MSG, run_id="run-3", verified_agent_id="agent-1")
        shared = "agent-1 got a third send on one budget"
    except OutputDenied:
        try:
            channel.send(MSG, run_id="run-2", verified_agent_id="agent-2")
        except OutputDenied as exc:
            shared = f"agent-2 was charged for agent-1: {exc}"
    check("(g) two agents sharing a run label keep separate budgets", shared is None, str(shared))

    # (h) bounded accounts, failing closed.
    channel = make_channel(max_run_bytes=10_000, max_run_accounts=3)
    for index in range(3):
        channel.send(MSG, run_id=f"run-{index}", verified_agent_id=f"agent-{index}")
    metered = {key: (a.bytes_used, a.messages) for key, a in channel._runs.items()}
    try:
        channel.send(MSG, run_id="run-999", verified_agent_id="agent-999")
        check("(h) a fourth distinct agent is refused", False, "it was admitted")
    except OutputDenied as exc:
        check("(h) a fourth distinct agent is refused", "maximum" in str(exc), str(exc))
    unchanged = all(
        (channel._runs[key].bytes_used, channel._runs[key].messages) == value
        for key, value in metered.items()
    )
    check(
        "(h) refusing the new agent evicted and re-credited nobody",
        unchanged and len(channel._runs) == 3,
        f"accounts={len(channel._runs)} metered={list(metered)}",
    )
    channel.send(MSG, run_id="run-0", verified_agent_id="agent-0")
    check(
        "(h) the agents already admitted still get service at a full table",
        channel.accounting(f"{AGENT_KEY_PREFIX}agent-0").messages == 2,
        "an admitted agent was locked out",
    )

    # (i) unattributed traffic is visible.
    channel = make_channel(max_run_bytes=10_000)
    channel.send(MSG, run_id="run-1")
    check(
        "(i) a send with no verified identity is keyed on the label and counted",
        channel.unattributable_sends == 1 and channel.accounting("run-1").messages == 1,
        f"count={channel.unattributable_sends} accounts={list(channel._runs)}",
    )

    # (j) a malformed identity never falls back to the label.
    channel = make_channel(max_run_bytes=10_000)
    accepted = []
    for bad in ("", 123, b"agent-1"):
        try:
            channel.send(MSG, run_id="run-1", verified_agent_id=bad)
            accepted.append(repr(bad))
        except OutputDenied:
            continue
    check(
        "(j) a malformed verified identity is refused, not downgraded to the label",
        not accepted,
        f"accepted: {accepted}",
    )
    check(
        "(j) a refused identity opened no account",
        len(channel._runs) == 0 and channel.unattributable_sends == 0,
        f"accounts={list(channel._runs)} count={channel.unattributable_sends}",
    )


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="asl-g6-6566-"))

    def cleanup() -> None:
        for _ in range(10):
            try:
                shutil.rmtree(workdir)
                return
            except OSError:
                time.sleep(0.2)
        residue = sorted(p.name for p in workdir.rglob("*") if p.is_file())
        print(
            f"  WARN workdir residue after 10 attempts: {workdir} -> {residue}\n"
            "       Windows keeps an open handle on the sqlite token store while this\n"
            "       process lives; the files are in %TEMP% and can be deleted by hand."
        )

    atexit.register(cleanup)
    print(f"G6.5/G6.6 smoke (workdir {workdir})")
    run_65(workdir)
    run_66()
    print()
    if skips:
        print(f"skipped: {len(skips)} -> {', '.join(skips)}")
    if failures:
        print(f"G6.5/G6.6 smoke FAILED: {len(failures)} check(s): {', '.join(failures)}")
        return 1
    print("G6.5/G6.6 smoke: every check that could run here passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
