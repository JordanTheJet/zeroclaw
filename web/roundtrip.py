"""Run the integrated React provider editor against a local ZeroClaw binary."""

import argparse
import asyncio
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
WEB_ROOT = Path.cwd()
BASE_COMMIT = "db50b7e45b47c420a5d1bba4b655f264f064a49c"
FIXTURE_COMMIT = "f36933d439998c4cad30b2802c9b24c9ebc2eac0"
HARNESS = "scripts/dev/test_live_model_switch.py"
FIXTURE = "tests/fixtures/live-model-v4.toml"
HASHES = {
    HARNESS: "bc88214b24c1638a2383105223e53a6872fd57add88a4ee06b1df521ead1387d",
    FIXTURE: "131e66f310bd4bb7d8fe1c17073d115fd75fe3a060b598598d31dadc0480727b",
}
sys.dont_write_bytecode = True


def git(*args):
    return subprocess.check_output(["git", *args], cwd=WEB_ROOT)


def fixture_file(repo, name, directory):
    path = repo / name
    if not path.is_file():
        path = directory / Path(name).name
        path.write_bytes(git("show", f"{FIXTURE_COMMIT}:{name}"))
    assert hashlib.sha256(path.read_bytes()).hexdigest() == HASHES[name], name
    return path


def load_module(path):
    spec = importlib.util.spec_from_file_location("switch_harness", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Provider:
    def __init__(self):
        self.secret = secrets.token_hex(24)
        self.calls = []

    async def respond(self, reader, writer):
        try:
            lines = (await reader.readuntil(b"\r\n\r\n")).splitlines()
            size = next(int(h.split(b":")[1]) for h in lines if h.lower().startswith(b"content-length:"))
            request = json.loads(await reader.readexactly(size))
            matched = any(h.lower() == ("authorization: bearer " + self.secret).encode() for h in lines)
            self.calls.append((request["model"], matched))
            text = "Web persistence verified."
            events = [
                {"type": "response.output_text.delta", "delta": text},
                {"type": "response.completed", "response": {"output": [], "output_text": text}},
            ]
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
            for event in events:
                writer.write(f"data: {json.dumps(event)}\n\n".encode())
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()


async def exercise(binary, root, env, mode, harness, provider):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    endpoint = root / "web.sock"
    daemon = await asyncio.create_subprocess_exec(
        binary, "daemon", "--host", "127.0.0.1", "--port", str(port), env=env, cwd=root,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        async with asyncio.timeout(15):
            while True:
                assert daemon.returncode is None, "daemon exited unexpectedly"
                try:
                    _, connection = await asyncio.open_connection("127.0.0.1", port)
                except OSError:
                    await asyncio.sleep(0.05)
                    continue
                connection.close()
                await connection.wait_closed()
                if endpoint.exists():
                    break
                await asyncio.sleep(0.05)
        client = await asyncio.create_subprocess_exec(
            "node", HERE / "editor.mjs", str(port), mode, env=env, cwd=WEB_ROOT,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(client.communicate(), timeout=25)
            if client.returncode:
                raise RuntimeError(err.decode().replace(provider.secret, "[synthetic]")[-1200:])
            assert provider.secret.encode() not in out
            result = json.loads(out.decode())
        finally:
            if client.returncode is None:
                client.kill()
                await client.wait()

        raw = (root / "config.toml").read_text()
        doc = tomllib.loads(raw)
        assert doc["schema_version"] == 5
        assert doc["providers"]["models"]["openai.old"]["model"] == "web.edited.v5"
        assert doc["agents"]["research"]["model_provider"] == "openai.old"
        assert doc["agents"]["support"]["model_provider"] == "openai.shared"
        assert "obsolete.write" not in raw and "***MASKED***" not in raw
        if mode == "restart":
            read, write = await asyncio.open_unix_connection(endpoint)
            try:
                session = harness.Session(read, write)
                await session.start("research")
                await session.prompt("Report test status.")
                event = await session.event("turn_complete")
                assert event["outcome"] == "completed"
                assert event["content"] == "Web persistence verified."
                assert provider.calls == [("web.edited.v5", True)]
            finally:
                write.close()
                await write.wait_closed()
        return result
    finally:
        if daemon.returncode is None:
            daemon.terminate()
            try:
                await asyncio.wait_for(daemon.wait(), timeout=6)
            except TimeoutError:
                daemon.kill()
                await daemon.wait()


async def main(repo):
    assert git("rev-parse", "HEAD:web") == git("rev-parse", f"{BASE_COMMIT}:web")
    assert not git("status", "--porcelain", "--", "web")
    data = {
        "head": BASE_COMMIT,
        "webTree": git("rev-parse", "HEAD:web").decode().strip(),
        "fixtureSource": FIXTURE_COMMIT,
        "node": subprocess.check_output(["node", "--version"], text=True).strip(),
        "renderer": "React test renderer with the live HTTP client and local daemon",
    }
    provider = Provider()
    with tempfile.TemporaryDirectory(prefix="webtest-") as work:
        root = Path(work)
        env = {
            "PATH": os.environ["PATH"], "LANG": "en_US.UTF-8", "TMPDIR": str(root),
            "ZEROCLAW_CONFIG_DIR": str(root), "ZEROCLAW_DATA_DIR": str(root / "data"),
            "ZEROCLAW_SOCKET": str(root / "web.sock"),
        }
        binary = root / "zeroclaw"
        shutil.copy2(repo / "target/debug/zeroclaw", binary)
        version = subprocess.check_output([binary, "--version"], text=True, env=env, cwd=root).strip()
        assert BASE_COMMIT[:10] in version, "Build the daemon at the registry base commit"
        data["binaryVersion"] = version
        with binary.open("rb") as stream:
            data["binarySha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
        harness = load_module(fixture_file(repo, HARNESS, root))
        fixture = fixture_file(repo, FIXTURE, root).read_text()
        server = await asyncio.start_server(provider.respond, "127.0.0.1", 0)
        async with server, asyncio.timeout(60):
            port = str(server.sockets[0].getsockname()[1])
            config = fixture.replace("PRIMARY_PORT", port).replace("LOCAL_PORT", port)
            config = config.replace("test-key", provider.secret)
            config += "\n[gateway]\nrequire_pairing = false\n"
            (root / "config.toml").write_text(config)
            data["phases"] = [
                await exercise(binary, root, env, mode, harness, provider)
                for mode in ("edit", "restart")
            ]
            data["providerAfterRestart"] = {
                "requests": len(provider.calls),
                "upstream": provider.calls[0][0],
                "originalCredentialMatched": provider.calls[0][1],
            }
    data["result"] = "PASS"
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so the assertions are enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=WEB_ROOT,
                        help="Source of the binary and pinned test inputs. Web source comes from the checkout in the current directory.")
    asyncio.run(main(parser.parse_args().repo.resolve()))
