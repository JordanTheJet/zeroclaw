#!/usr/bin/env python3
"""Capture the events needed for a privacy-safe replay of the existing CLI test.

Run from the checkout containing scripts/dev/test_live_model_switch.py.
Usage: python3 -B record.py BINARY --expect live --revision FULL_COMMIT_ID
"""
import argparse
import ast
import hashlib
import json
import re
import sys
import time
from pathlib import Path


def sha256(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


if not __debug__:
    sys.exit("The test requires Python assertions.")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("--expect", choices=["live", "busy"], required=True)
parser.add_argument("--revision", required=True)
args = parser.parse_args()
assert re.fullmatch(r"[a-f0-9]{40}", args.revision)
test = Path("scripts/dev/test_live_model_switch.py").resolve()
fixture = Path("tests/fixtures/live-model-v4.toml").resolve()
assert sha256(test) == "788cacf7f1d1c093ce2521e03792f84285d61448ae288c2969d8163cb72cc1a0"
assert sha256(fixture) == "131e66f310bd4bb7d8fe1c17073d115fd75fe3a060b598598d31dadc0480727b"
binary_hash = sha256(args.binary)

# Add observers in memory, never writing into the checkout. Each key names
# a line after which an event was observed. The clock starts at the first.
hooks = {
    'assert approval["tool_name"] == "file_read"': 'observe("approval", tool=approval["tool_name"])',
    'await old.streaming.wait()': 'observe("stream", model=old.requests[-1])',
    'await sibling.prompt("Check the other session.")': 'observe("cli_started", selection=SELECTION)',
    'await sibling.completed("support")': 'observe("sibling", model="support", completed=True)',
    'detail = (stdout + stderr).decode(errors="replace")': 'observe("cli_collected", exit=edit.returncode, busy_error=-32002 if "-32002" in detail else None)',
    'elapsed = asyncio.get_running_loop().time() - started': 'observe("joint", seconds=round(elapsed, 6), primary=list(old.requests), local=list(new.requests))',
    'assert records[0]["outcome"] == expected_outcome, records[0]["outcome"]': 'observe("receipt", outcome=records[0]["outcome"], revision=revision["sequence"])',
    'old.release.set()': 'observe("release", selection=saved_selection(config))',
    'await research.completed("old")': 'observe("first_reply", model="old", completed=True)',
    'assert SENTINEL in outputs[0]["raw_output"], "file_read did not return the sentinel"': 'observe("approved", name=calls[0]["name"], calls=len(calls), results=len(outputs))',
    'await research.completed(next_model)': 'observe("next_reply", model=next_model, primary=list(old.requests), local=list(new.requests))',
    'await probe.rpc("initialize", protocol_version=1)': 'observe("verified", same_socket=True, existing_sessions=len(sessions)-1, new_connection=True, daemon_running=daemon.returncode is None)',
}
events = []


def observe(kind, **values):
    events.append((time.monotonic_ns(), dict(event=kind, **values)))


lines = test.read_text().splitlines()
recorded = []
remaining = dict(hooks)
for line in lines:
    recorded.append(line)
    code = line.strip()
    # The first old.release.set is the actual release. The second is cleanup.
    if code in remaining:
        indent = line[:len(line)-len(line.lstrip())]
        recorded.append(indent + remaining.pop(code))
assert not remaining, sorted(remaining)
instrumented = "\n".join(recorded)


class StripObservers(ast.NodeTransformer):
    def visit_Expr(self, node):
        if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
            if node.value.func.id == "observe":
                return None
        return node


# Check that ALL original instructions and assertions are present in order.
assert ast.dump(StripObservers().visit(ast.parse(instrumented))) == ast.dump(ast.parse(test.read_text()))
ns = {"__name__": "recorded_test", "__file__": str(test), "observe": observe}
exec(compile(instrumented, str(test), "exec"), ns)
sys.argv = [str(test), str(args.binary), "--expect", args.expect]
ns["asyncio"].run(ns["main"]())
assert sha256(args.binary) == binary_hash
assert events[-1][1]["daemon_running"]
trace = {
    "revision": args.revision,
    "binary_sha256": binary_hash,
    "test_sha256": sha256(test),
    "fixture_sha256": sha256(fixture),
    "mode": args.expect,
    "command": "zeroclaw config set --no-interactive agents.research.model_provider openai.new",
    "clock": "Seconds since the first pending approval, using the monotonic clock.",
    "notes": "The CLI result is collected after the second Support session has answered. Timings include both tasks. The test releases the original stream only after the edit returns.",
    "events": [
        dict(t=round((tick-events[0][0])/1_000_000_000, 6), **event)
        for tick, event in events
    ],
    "assertions": "passed",
}
Path(__file__).with_name(args.expect+".json").write_text(json.dumps(trace, indent=2)+"\n")
