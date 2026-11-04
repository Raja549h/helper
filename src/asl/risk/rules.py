"""Fast deterministic risk rules over already-normalized tool arguments.

Heuristic only. This module is a cheap first pass in front of the policy engine
and the sandbox; it is **not a security boundary and not a substitute for
either**. What it can do is look at the *structure* of a command line that
``asl.risk.normalize`` has already decoded and tokenized with ``shlex`` -- which
interpreter is being asked to run inline code, whether ``find`` is being told to
delete or to exec, whether one program's output is being handed to a shell. What
it cannot do is prove anything: it never parses a full shell grammar, never
follows a redirect, never opens a file and cannot see a payload that is still
encoded by the time it arrives. A zero here means "this shape is not on the
watch list", never "this call is safe".

Scores are additive and capped, and every finding carries a reason so the
decision is auditable. Reason strings are rendered from sorted names: a reason
that stringified a set would change order between processes, and the audit chain
hashes the events those reasons land in.
"""

from __future__ import annotations

import shlex
from typing import Any

DANGEROUS_COMMANDS = {
    "rm",
    "mkfs",
    "dd",
    "wget",
    "curl",
    "nc",
    "netcat",
    "bash",
    "sh",
    "eval",
    "exec",
}
DANGEROUS_FLAGS = {"-rf", "-f"}

#: Argument keys whose value is a command line.
COMMAND_KEYS = ("cmd", "command", "script", "shell")

#: Interpreters and the flags that make them run code straight off the command
#: line. The flag has to follow the interpreter within this many tokens.
INLINE_CODE_FLAGS: dict[str, tuple[str, ...]] = {
    "python": ("-c",),
    "python2": ("-c",),
    "python3": ("-c",),
    "pypy": ("-c",),
    "pypy3": ("-c",),
    "python3.11": ("-c",),
    "node": ("-e", "--eval"),
    "deno": ("-e",),
    "perl": ("-e",),
    "ruby": ("-e",),
    "php": ("-r",),
    "lua": ("-e",),
    "osascript": ("-e",),
    "expect": ("-c",),
    "wish": ("-c",),
    "tclsh": ("-c",),
    "sh": ("-c",),
    "bash": ("-c",),
    "dash": ("-c",),
    "zsh": ("-c",),
    "ksh": ("-c",),
    "fish": ("-c",),
    "csh": ("-c",),
    "powershell": ("-command", "-c", "-enc", "-encodedcommand"),
    "pwsh": ("-command", "-c", "-enc", "-encodedcommand"),
    "cmd": ("/c",),
}
_MAX_INLINE_WINDOW = 3

#: Programs that execute what a pipe hands them.
PIPE_EXECUTORS = {
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "fish",
    "python",
    "python2",
    "python3",
    "pypy",
    "pypy3",
    "node",
    "deno",
    "perl",
    "ruby",
    "php",
    "lua",
    "osascript",
    "powershell",
    "pwsh",
    "cmd",
}

#: How many tokens after a pipe we still count as "the program being fed".
_MAX_PIPE_WINDOW = 2

INLINE_CODE_SCORE = 55
FIND_DELETE_SCORE = 60
FIND_EXEC_SCORE = 55
PIPED_TO_INTERPRETER_SCORE = 70

MAX_SCORE = 100


def _program_name(token: str) -> str:
    """``/usr/bin/python3.11`` -> ``python3.11``; lowercase, no drive letters."""
    name = token.lower().replace("\\", "/")
    return name.rsplit("/", 1)[-1]


def _token_lists(parsed_args: dict[str, Any]) -> list[list[str]]:
    """Every command line in the arguments, tokenized once each.

    ``normalize_and_parse`` hands us ``*_tokens`` next to the raw string; if only
    the raw string is present we tokenize it here, so this module's view of a
    command does not depend on which caller built the dict. Duplicate token
    lists (the same command under ``cmd`` and ``cmd_tokens``) are scored once.
    """
    lists: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    for key, value in parsed_args.items():
        tokens: list[str] | None = None
        if key.endswith("_tokens") and isinstance(value, list):
            tokens = [str(token) for token in value]
        elif key in COMMAND_KEYS and isinstance(value, str):
            try:
                tokens = shlex.split(value)
            except ValueError:
                continue  # already scored as *_malformed
        if tokens is None:
            continue
        fingerprint = tuple(tokens)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        lists.append(tokens)
    return lists


def _structural_findings(tokens: list[str]) -> list[tuple[int, str]]:
    """Shape-level findings for one tokenized command line."""
    findings: list[tuple[int, str]] = []
    names = [_program_name(token) for token in tokens]

    for index, name in enumerate(names):
        flags = INLINE_CODE_FLAGS.get(name)
        if not flags:
            continue
        window = names[index + 1 : index + 2 + _MAX_INLINE_WINDOW]
        for candidate in window:
            if candidate in flags:
                findings.append(
                    (
                        INLINE_CODE_SCORE,
                        f"Structural: inline code executed by {name} {candidate} "
                        f"(heuristic: interpreter fed code straight from the command line).",
                    )
                )
                break

    if "find" in names:
        if "-delete" in names:
            findings.append(
                (
                    FIND_DELETE_SCORE,
                    "Structural: find invoked with -delete (heuristic: recursive file removal "
                    "without a confirmation path).",
                )
            )
        if "-exec" in names or "-execdir" in names:
            exec_flag = "-execdir" if "-execdir" in names else "-exec"
            findings.append(
                (
                    FIND_EXEC_SCORE,
                    f"Structural: find invoked with {exec_flag} (heuristic: an arbitrary program "
                    "runs per matched file).",
                )
            )

    for index, token in enumerate(tokens):
        if token != "|":  # nosec: B105 - '|' is the shell pipe separator, not a credential
            continue
        window = names[index + 1 : index + 1 + _MAX_PIPE_WINDOW]
        executor = next((name for name in window if name in PIPE_EXECUTORS), None)
        if executor:
            findings.append(
                (
                    PIPED_TO_INTERPRETER_SCORE,
                    f"Structural: piped output handed to the interpreter {executor} "
                    "(heuristic: fetched or generated code executed without review).",
                )
            )

    return findings


def evaluate_rules(tool_name: str, parsed_args: dict[str, Any]) -> tuple[int, list[str]]:
    """Evaluate the fast deterministic rules over normalized arguments.

    Returns ``(score_penalty, reasons)``. Heuristic only: see the module
    docstring -- a score of 0 is the absence of a known shape, not a guarantee,
    and a high score is not proof of intent. The policy engine and the sandbox
    decide what may run; this decides how hard to look.
    """
    score = 0
    reasons: list[str] = []

    # Check parsed shell commands
    for key, val in parsed_args.items():
        if key.endswith("_malformed") and val is True:
            score += 40
            reasons.append("Malformed shell command detected (possible evasion).")
            continue

        if key.endswith("_tokens") and isinstance(val, list):
            tokens = set(str(token) for token in val)
            # Find dangerous binaries
            found_cmds = tokens.intersection(DANGEROUS_COMMANDS)
            if found_cmds:
                score += 50
                reasons.append(f"Dangerous command invoked: {', '.join(sorted(found_cmds))}")
            # Find dangerous flags in combination with rm (simplistic heuristic)
            if "rm" in tokens and any(f in tokens for f in DANGEROUS_FLAGS):
                score += 100  # Immediate High Risk
                reasons.append("Recursive/forced deletion detected.")

    # Structural checks over the tokenized command line: what the interpreter is
    # being asked to do, not whether a name appears somewhere in the string.
    for tokens in _token_lists(parsed_args):
        for finding_score, finding_reason in _structural_findings(tokens):
            score += finding_score
            reasons.append(finding_reason)

    # Generic argument string checks (e.g., path traversal that bypassed basic canonicalization somehow, or evaluating code)
    for v in parsed_args.values():
        if isinstance(v, str) and ("__import__" in v or "eval(" in v):
            score += 80
            reasons.append("Python code execution patterns detected.")

    return min(score, MAX_SCORE), reasons
