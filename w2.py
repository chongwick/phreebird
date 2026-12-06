#!/usr/bin/env python3
"""
Send a single prompt to Claude via the Claude Agent SDK and print the answer.

Usage:
    pip install -U claude-agent-sdk
    export ANTHROPIC_API_KEY=...
    python worker.py "your prompt here" [--model <model>]

The prompt can also be piped in on stdin:
    echo "your prompt" | python worker.py
"""
import argparse
import asyncio
import sys

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    TextBlock,
    query,
)


async def ask(prompt, model):
    options = ClaudeAgentOptions(model=model)
    async for msg in query(prompt=prompt, options=options):
        if isinstance(msg, AssistantMessage):
            for block in msg.content:
                if isinstance(block, TextBlock):
                    print(block.text, flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("prompt", nargs="?", help="prompt text (or pipe it on stdin)")
    p.add_argument("--model", default="claude-opus-5-5", help="defaults to 4.8")
    args = p.parse_args()

    prompt = args.prompt if args.prompt is not None else sys.stdin.read()
    prompt = prompt.strip()
    if not prompt:
        p.error("no prompt given (pass as an argument or pipe on stdin)")

    asyncio.run(ask(prompt, args.model))


if __name__ == "__main__":
    main()
