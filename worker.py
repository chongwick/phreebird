#!/usr/bin/env python3
"""
Send a single prompt to Claude via the Claude Agent SDK and print the answer.

Usage:
    pip install -U claude-agent-sdk
    export ANTHROPIC_API_KEY=...
    python worker.py "your prompt here" [--model <model>] [--context prior.json]
                     [--budget <usd>]

The prompt can also be piped in on stdin:
    echo "your prompt" | python worker.py

With --context, a JSON file of pre-existing conversation turns is seeded as
resumed history and the prompt continues that conversation.

With --budget, the run stops once that many US dollars have been spent, even
if the task is unfinished. Exit status is 0 when the task completed within
budget, 2 when the budget ran out first, and 1 on any other error.
"""
import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultError,
    ResultMessage,
    TextBlock,
    project_key_for_directory,
    query,
)


def _cli_version(default="2.1.308"):
    """Best-effort Claude Code CLI version to stamp on seeded transcript
    entries. Resume is tolerant of the value; this just keeps it plausible."""
    claude = shutil.which("claude")
    if claude:
        try:
            out = subprocess.run([claude, "--version"], capture_output=True,
                                 text=True, timeout=10).stdout.strip()
            m = out.split()
            if m:
                return m[0]  # e.g. "2.1.308 (Claude Code)" -> "2.1.308"
        except Exception:
            pass
    return default


def load_context(path):
    """Load pre-existing conversation turns from a JSON file.

    Accepts either a bare list of ``{"role", "content"}`` messages or an
    object with a ``"messages"`` key wrapping that list. ``role`` must be
    "user" or "assistant"; ``content`` is a string or a list of content
    blocks (passed through unchanged). The list should start with a user
    turn and alternate, mirroring a real transcript.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    messages = data["messages"] if isinstance(data, dict) else data
    if not isinstance(messages, list) or not messages:
        raise ValueError(f"{path}: expected a non-empty list of messages")
    for i, m in enumerate(messages):
        if not isinstance(m, dict) or "role" not in m or "content" not in m:
            raise ValueError(f"{path}: message {i} needs 'role' and 'content'")
        if m["role"] not in ("user", "assistant"):
            raise ValueError(
                f"{path}: message {i} role must be user/assistant, got "
                f"{m['role']!r}")
    if messages[0]["role"] != "user":
        raise ValueError(f"{path}: first message must have role 'user'")
    return messages


def _projects_dir():
    """The Claude Code projects directory, honoring CLAUDE_CONFIG_DIR exactly
    as the SDK/CLI does, so the seeded transcript lands where resume reads."""
    cfg = os.environ.get("CLAUDE_CONFIG_DIR")
    base = Path(cfg) if cfg else Path.home() / ".claude"
    return Path(unicodedata.normalize("NFC", str(base))) / "projects"


def seed_session(cwd, messages, git_branch=None):
    """Write ``messages`` as a session transcript the CLI can resume from, and
    return the new session id. Running the query with resume=<this id> (and the
    same cwd) makes the pre-existing turns the real history the prompt
    continues."""
    sid = str(uuid.uuid4())
    version = _cli_version()
    pdir = _projects_dir() / project_key_for_directory(str(cwd))
    pdir.mkdir(parents=True, exist_ok=True)

    parent, lines = None, []
    for m in messages:
        role, content = m["role"], m["content"]
        if role == "assistant" and isinstance(content, str):
            content = [{"type": "text", "text": content}]
        u = str(uuid.uuid4())
        entry = {
            "parentUuid": parent,
            "isSidechain": False,
            "type": role,
            "uuid": u,
            "timestamp": datetime.now(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "sessionId": sid,
            "cwd": str(cwd),
            "version": version,
            "userType": "external",
            "message": {"role": role, "content": content},
        }
        if git_branch:
            entry["gitBranch"] = git_branch
        lines.append(json.dumps(entry))
        parent = u

    (pdir / f"{sid}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sid


async def ask(prompt, model, resume=None, cwd=None, budget_usd=None):
    """Run the prompt, printing assistant text as it arrives.

    Returns a process exit status: 0 if the task ran to completion, 2 if
    ``budget_usd`` was exhausted first, 1 on any other error result.
    """
    options = ClaudeAgentOptions(model=model, resume=resume, cwd=cwd,
                                 max_budget_usd=budget_usd)
    status = 0
    try:
        async for msg in query(prompt=prompt, options=options):
            if isinstance(msg, AssistantMessage):
                for block in msg.content:
                    if isinstance(block, TextBlock):
                        print(block.text, flush=True)
            elif isinstance(msg, ResultMessage):
                spent = msg.total_cost_usd
                cost = "unknown cost" if spent is None else f"${spent:.4f}"
                if msg.subtype == "error_max_budget_usd":
                    status = 2
                    note = "budget expended; stopping"
                elif msg.is_error:
                    status = 1
                    note = f"error result ({msg.subtype})"
                else:
                    note = "task completed"
                budget = "" if budget_usd is None else f" of ${budget_usd:.4f}"
                print(f"[{note}: spent {cost}{budget} over "
                      f"{msg.num_turns} turn(s)]", file=sys.stderr, flush=True)
    except ResultError:
        # The CLI reports running out of budget as an error result, which the
        # SDK re-raises after we have already seen (and reported) it above.
        if status == 0:
            raise
    return status


def main():
    p = argparse.ArgumentParser()
    p.add_argument("prompt", nargs="?", help="prompt text (or pipe it on stdin)")
    p.add_argument("--model", default="claude-opus-4-6", help="defaults to 5.5")
    p.add_argument("--budget", type=float, metavar="USD",
                   help="stop once this many US dollars have been spent, even "
                        "if the task is unfinished (exit status 2)")
    p.add_argument("--context", type=Path,
                   help="JSON file of pre-existing conversation turns "
                        "(list of {role, content}, or {\"messages\": [...]}). "
                        "Seeded as resumed history; the prompt continues that "
                        "conversation.")
    args = p.parse_args()

    if args.budget is not None and args.budget <= 0:
        p.error("--budget must be greater than 0")

    prompt = args.prompt if args.prompt is not None else sys.stdin.read()
    prompt = prompt.strip()
    if not prompt:
        p.error("no prompt given (pass as an argument or pipe on stdin)")

    # Pre-existing context: materialize it as a resumable session so the prompt
    # continues that conversation rather than starting cold. Anchor to the
    # current working directory, which is where the query runs.
    resume = None
    cwd = os.getcwd()
    if args.context:
        messages = load_context(args.context)
        try:
            branch = subprocess.run(
                ["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
                capture_output=True, text=True, timeout=10).stdout.strip() or None
        except Exception:
            branch = None
        resume = seed_session(cwd, messages, git_branch=branch)
        print(f"[seeded {len(messages)} context turn(s) into session {resume}]",
              file=sys.stderr, flush=True)

    return asyncio.run(ask(prompt, args.model, resume=resume, cwd=cwd,
                           budget_usd=args.budget))


if __name__ == "__main__":
    sys.exit(main())
