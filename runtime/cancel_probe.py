"""Isolated synthetic acceptance probes against the candidate in the checkout."""
import asyncio
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path.cwd() / "scripts/dev"))
import test_live_model_switch as harness


def outcomes(status, session):
    return [
        (r["path"], r["outcome"], r["revision"]["sequence"], r["target"]["generation"])
        for r in status["records"]
        if r["target"].get("id") == session.session_id
    ]


async def cli(binary, root, env, selection):
    edit = await asyncio.create_subprocess_exec(
        binary, 'config', 'set', '--no-interactive', '.'.join(harness.SELECTION), selection,
        env=env, cwd=root, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await edit.communicate()
        assert edit.returncode == 0, (stdout + stderr).decode(errors="replace")
        assert harness.saved_selection(root / 'config.toml') == selection
    finally:
        if edit.returncode is None:
            edit.kill()
            await edit.wait()


async def cancel_stream(binary, root, env, _, sessions, old, new):
    research, support, sibling = sessions
    for session, agent in zip(sessions, ("research", "support", "support")):
        await session.start(agent)
    before = (await research.status())["published_revision"]
    assert support.workspace.resolve().is_relative_to(root.resolve())
    support.workspace.mkdir(parents=True, exist_ok=True)
    (support.workspace / "sentinel.txt").write_text(harness.SENTINEL)
    await support.prompt("Read sentinel.txt once.")
    approval = await support.event("approval_request")
    assert approval['tool_name'] == "file_read"
    await research.prompt("Begin a stream that will be cancelled.")
    await old.streaming.wait()
    started = time.perf_counter()
    await harness.edit_during_stream(binary, root, env, "live", sibling)
    await asyncio.sleep(max(0, 3.25 - (time.perf_counter() - started)))
    assert harness.saved_selection(root / 'config.toml') == 'openai.new'
    status = await research.status()
    revision = status["published_revision"]
    assert revision["epoch"] == before["epoch"]
    assert revision["sequence"] == before["sequence"] + 1
    pending = outcomes(status, research)
    print("pre-cancel owner records:", pending, flush=True)
    assert len(pending) == 1 and pending[0][:3] == (harness.SELECTION, 'pending', revision["sequence"])
    assert old.requests == ['support', 'old', 'support'] and not new.requests
    ack = await research.rpc("session/cancel", session_id=research.session_id)
    assert ack['cancelled'] and ack['session_id'] == research.session_id
    terminal = await asyncio.wait_for(research.event("turn_complete"), timeout=6)
    assert terminal["outcome"] == "cancelled", terminal["outcome"]
    installed = await research.status()
    harness.verify_application(installed, before, research.session_id)
    assert outcomes(installed, research)[0][3] == pending[0][3]
    print('terminal:', terminal['outcome'], 'post-cancel owner records:', outcomes(installed, research), flush=True)
    assert not old.release.is_set()
    await research.prompt("Check the selected model.")
    await research.completed("new")
    assert not old.release.is_set()
    old.release.set()
    await support.approve_and_verify_read(approval)
    assert old.requests == ["support", "old", "support", "support"]
    assert new.requests == ["new"]
    for session in sessions:
        assert (await session.status())['published_revision'] == revision
        assert not any(event["type"] == "turn_complete" for event in session.events)
    return ('PASS cancellation: old provider held past %.2fs; pending, cancelled, applied_live on same '
            'session and revision; one new request completed before old release, Support read once' % (time.perf_counter() - started))


async def override_stream(binary, root, env, _, sessions, old, new):
    original, inherited, fresh = sessions
    await original.start("research")
    await inherited.start("research")
    pin = await original.rpc("session/configure", session_id=original.session_id,
                             overrides={"model_provider": "openai.old"})
    assert pin['overrides']['model_provider'] == 'openai.old'
    before = (await original.status())['published_revision']
    await original.prompt("Start on the explicitly selected model.")
    await old.streaming.wait()
    await cli(binary, root, env, "openai.new")
    owner = await original.status()
    other = await inherited.status()
    print("override and default respective records:", outcomes(owner, original), outcomes(other, inherited))
    assert not outcomes(owner, original)
    harness.verify_application(other, before, inherited.session_id)
    await inherited.prompt("The inherited session should have changed.")
    await inherited.completed("new")
    await fresh.start('research')
    await fresh.prompt("A new session should use the same new default.")
    await fresh.completed("new")
    old.release.set()
    await original.completed("old")
    await original.prompt('Remain explicitly selected.')
    await original.completed("old")
    assert old.requests == ['old', 'old'] and new.requests == ['new', 'new']
    assert not outcomes(await original.status(), original)
    return "PASS explicit override: pinned old -> old, inheriting and newly created sessions -> new"


class FailingSupport(harness.Provider):
    async def respond(self, reader, writer):
        headers = await reader.readuntil(b"\r\n\r\n")
        length = next(int(line.split(b":")[1]) for line in headers.splitlines()
                      if line.lower().startswith(b"content-length:"))
        body = await reader.readexactly(length)
        request = json.loads(body)
        print("wire request:", request["model"], "stream:", request.get("stream"))
        if request["model"] == "support":
            self.requests.append("support")
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\n"
                         b"Content-Length: 2\r\nConnection: close\r\n\r\n{}")
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return
        if not request.get("stream"):
            model=request["model"]
            self.requests.append(model)
            payload = json.dumps({
                "id":"mock", "object":"response", "status":"completed", "model":model,
                "output_text":f"Answered by {model}.",
                "output":[{"type":"message","role":"assistant","content":[
                    {"type":"output_text","text":f"Answered by {model}."}]}]
            }).encode()
            writer.write((f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                          f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode()+payload)
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            return
        replay = asyncio.StreamReader()
        replay.feed_data(headers + body)
        replay.feed_eof()
        await super().respond(replay, writer)


async def registry_change(editor, mutate):
    snapshot = await editor.rpc('config/provider-registry')
    changed = deepcopy(snapshot)
    mutate(changed)
    result = await editor.rpc('config/provider-registry-set', expected=snapshot, registry=changed)
    return result['revision']


async def fallback(binary, root, env, _, sessions, old, new):
    research, support, editor = sessions
    await editor.rpc("initialize", protocol_version=1)
    old.release.set()
    def install_fallback(doc):
        doc['fallback']['openai.shared'] = ['openai.old']
    await registry_change(editor, install_fallback)
    await support.start('support')
    await research.start('research')
    await support.prompt('Use the fallback before the model edit.')
    await support.completed('old')
    assert old.requests == ['support', 'old'], old.requests
    await research.prompt('Use the same model directly before the edit.')
    await research.completed('old')
    def update(doc):
        doc['models']['openai.old']['model'] = 'revised'
    revision = await registry_change(editor, update)
    a = outcomes(await research.status(), research)
    b = outcomes(await support.status(), support)
    print("fallback direct and dependent owner records:", a, b)
    await support.prompt('Use the fallback after the model edit.')
    await support.completed('revised')
    await research.prompt('Use the same model directly after the edit.')
    await research.completed('revised')
    print('fallback provider requests:', old.requests)
    assert old.requests == ['support','old','old','support','revised','revised']
    assert not new.requests
    for records in (a,b):
        assert any(r[1] == 'applied_live' and r[2] == revision['sequence'] for r in records)
    return 'PASS shared fallback: primary failure used old then revised; shared target and fallback-only session matched'


async def run(binary, case, folder):
    harness.check_switch = case
    old = FailingSupport() if case is fallback else harness.Provider()
    new = harness.Provider()
    primary = await asyncio.start_server(old.respond, "127.0.0.1", 0)
    local = await asyncio.start_server(new.respond, "127.0.0.1", 0)
    async with primary, local, asyncio.timeout(30):
        root = folder / case.__name__
        root.mkdir(mode=0o700)
        config = Path("tests/fixtures/live-model-v4.toml").read_text()
        config = config.replace("PRIMARY_PORT", str(primary.sockets[0].getsockname()[1]))
        config = config.replace("LOCAL_PORT", str(local.sockets[0].getsockname()[1]))
        (root / "config.toml").write_text(config)
        try:
            return await harness.exercise(binary, root, "live", old, new)
        finally:
            print(case.__name__, old.requests, new.requests, flush=True)


async def two_inheriting(binary, root, env, _, sessions, old, new):
    streaming, idle, support = sessions
    await streaming.start("research")
    await idle.start("research")
    await support.start("support")
    assert streaming.session_id != idle.session_id
    before = (await streaming.status())["published_revision"]
    await streaming.prompt("Hold the original route.")
    await old.streaming.wait()
    await cli(binary, root, env, "openai.new")
    initial = await streaming.status()
    harness.verify_application(initial, before, streaming.session_id, "pending")
    harness.verify_application(initial, before, idle.session_id)
    assert not outcomes(initial, support)
    print("First save, streaming", outcomes(initial, streaming), "idle", outcomes(initial, idle))
    await cli(binary, root, env, "openai.new")
    repeated = await idle.status()
    # Every successful save advances publication. Only changed paths
    # receive new application records. Keep the two revisions distinct.
    revision = initial["published_revision"]
    assert repeated["published_revision"]["epoch"] == revision["epoch"]
    assert repeated["published_revision"]["sequence"] == revision["sequence"] + 1
    for owner in sessions:
        assert outcomes(repeated, owner) == outcomes(initial, owner)
    print("Retry published revision", repeated["published_revision"]["sequence"],
          "and retained both session receipts on revision", revision["sequence"])
    await idle.prompt("Use the new model now.")
    await idle.completed("new")
    assert not old.release.is_set() and new.requests == ["new"]
    old.release.set()
    await streaming.completed("old")
    settled = await streaming.status()
    assert settled["published_revision"] == repeated["published_revision"]
    for owner in (streaming, idle):
        records = [r for r in settled["records"] if r["target"].get("id") == owner.session_id]
        assert len(records) == 1 and records[0]["revision"] == revision
        assert records[0]["path"] == harness.SELECTION and records[0]["outcome"] == "applied_live"
        assert records[0]["target"]["generation"] == outcomes(initial, owner)[0][3]
    assert not outcomes(settled, support)
    await streaming.prompt("Verify the next turn.")
    await streaming.completed("new")
    assert old.requests == ["old"] and new.requests == ["new", "new"]
    return "PASS two inheriting Research sessions, one pending and one applied on the same revision, both then used new"


def digest(binary):
    with binary.open('rb') as src:
        return hashlib.file_digest(src,'sha256').hexdigest()


async def main():
    tests = {'cancel':cancel_stream,'override':override_stream,'fallback':fallback,'inheriting':two_inheriting}
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="zc-cancel-") as tmp:
        folder = Path(tmp)
        binary = Path('target/debug/zeroclaw').resolve(strict=True)
        original = digest(binary)
        print('Binary SHA256', original, flush=True)
        for key in sys.argv[1:] or tests.keys():
            print(await run(binary, tests[key], folder),flush=True)
        assert digest(binary) == original


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    asyncio.run(main())
