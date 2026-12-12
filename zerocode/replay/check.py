import contextlib
import hashlib
import json
import os
import subprocess
import tempfile
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = Path.cwd()
BIN = REPO / "target/debug"
ZC = BIN / "zeroclaw"
TUI = BIN / "zerocode"
assert TUI.is_file() and ZC.is_file()
os.umask(0o077)
scratch = Path(tempfile.mkdtemp(prefix="t-", dir=ROOT))
print(f"Evidence directory {scratch}", flush=True)
socket = scratch / "rpc"
tmux_socket = scratch / "tm"
env = {
    "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
    "LANG": "en_US.UTF-8",
    "TERM": "xterm-256color",
    "SHELL": "/bin/sh",
    "ZEROCLAW_CONFIG_DIR": str(scratch),
    "ZEROCLAW_DATA_DIR": str(scratch / "data"),
    "ZEROCLAW_SOCKET": str(socket),
    "TMPDIR": str(scratch),
}
requests = []


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_error(404)

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if self.path != "/responses":
            self.send_error(404)
            return
        model = payload["model"]
        requests.append({"server": self.server.role, "model": model})
        (scratch / "requests.json").write_text(json.dumps(requests, indent=2))
        message = f"Loopback reply from {model}."
        events = [
            {"type": "response.output_text.delta", "delta": message},
            {"type": "response.completed", "response": {"output": [], "output_text": message}},
        ]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for event in events:
            self.wfile.write(("data: " + json.dumps(event) + "\n\n").encode())
        self.wfile.flush()


def run(*cmd, check=True):
    return subprocess.run(cmd, cwd=scratch, env=env, check=check, text=True,
                          timeout=8, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def tm(*args, check=True):
    return run("/opt/homebrew/bin/tmux", "-f", "/dev/null", "-S", str(tmux_socket),
               *args, check=check)


def capture(window):
    return tm("capture-pane", "-p", "-t", f"test:{window}").stdout


def wait(window, name, *needles, seconds=8):
    end = time.monotonic() + seconds
    while True:
        pane = capture(window)
        assert "test-key" not in pane, "fixture key visible"
        if all(term.lower() in pane.lower() for term in needles):
            raw = tm("capture-pane", "-e", "-p", "-t", f"test:{window}").stdout
            import re
            plain = re.sub(r"\x1b\[[0-9;:]*m", "", raw)
            assert all(term.lower() in plain.lower() for term in needles)
            assert "test-key" not in plain
            (scratch / (name + ".txt")).write_text(plain)
            (scratch / (name + ".ansi")).write_text(raw)
            print(name, flush=True)
            return pane
        if time.monotonic() >= end:
            (scratch / (name + "-error.txt")).write_text(pane)
            print("\n".join(line.rstrip() for line in pane.splitlines() if line.strip()))
            raise TimeoutError(f"waiting for {name} {needles}")
        time.sleep(0.1)


def send(window, *keys, literal=False):
    tm("send-keys", "-t", f"test:{window}", *(["-l", "--"] if literal else []), *keys)
    time.sleep(0.27)


def exercise():
    tm("new-session", "-d", "-x", os.getenv("COLS", "160"), "-y", os.getenv("ROWS", "50"), "-s", "test", "-n", "config",
       "-c", str(scratch), str(TUI), "--config-dir", ".", "--fresh")
    wait("config", "01-dashboard", "Dashboard", "Config", "Chat")
    send("config", "M-Right")
    wait("config", "02-config", "Provider registry")
    send("config", "/registry", literal=True)
    wait("config", "03-filter", "Provider registry")
    send("config", "Enter")
    send("config", "Enter")
    editor = wait("config", "04-editor", "Provider registry (JSON)", "openai.", "save")
    if os.environ.get("EDIT_REGISTRY"):
        lines = editor.splitlines()
        model = next(i for i, line in enumerate(lines) if '"model": "new"' in line)
        revision = next(i for i, line in enumerate(lines) if '"revision":' in line)
        send("config", *(["Up"] * (revision + 1 - model)))
        send("config", "End", "Left", "Left")
        send("config", "-edited", literal=True)
        wait("config", "04-draft", "new-edited", "pending")
        send("config", "C-s")
        wait("config", "04-saved", "saved", "providers")
        send("config", "Enter")
        wait("config", "04-reopened", "new-edited")
    tm("send-keys", "-t", "test:config", "-N", "180", "Up")
    wait("config", "04-masked", "connections", "api_key", "openai.new")

    tm("new-window", "-d", "-t", "test:", "-n", "chat", "-c", str(scratch),
       str(TUI), "--config-dir", str(scratch), "--fresh", "--agent", "research")
    tm("select-window", "-t", "test:chat")
    wait("chat", "05-chat", "research", "old")
    send("chat", "Return the first loopback response.", literal=True)
    send("chat", "Enter")
    wait("chat", "06-before", "Loopback reply from old.")
    send("chat", "/model-provider", literal=True)
    wait("chat", "06-command", "/model-provider")
    send("chat", "Enter")
    picker = wait("chat", "07-picker", "Select configured model", "openai.new", "openai.old")
    rows = picker.split("Select configured model")[-1].splitlines()
    pos = lambda name: next(n for n, row in enumerate(rows) if name in row)
    delta = pos("openai.new") - pos("openai.old")
    send("chat", *(["Up" if delta < 0 else "Down"] * abs(delta)))
    wait("chat", "07-picked", "Select configured model", "openai.new", "openai.old")
    send("chat", "Enter")
    wait("chat", "08-switched", "openai.new", "switched")
    send("chat", "Return the second loopback response.", literal=True)
    send("chat", "Enter")
    chosen = "new-edited" if os.environ.get("EDIT_REGISTRY") else "new"
    wait("chat", "09-after", f"Loopback reply from {chosen}.", "Loopback reply from old.")
    assert requests == [{"server": "primary", "model": "old"}, {"server": "local", "model": chosen}], requests
    cfg = tomllib.loads((scratch / "config.toml").read_text())
    assert cfg["agents"]["research"]["model_provider"] == "openai.old"
    assert cfg["agents"]["support"]["model_provider"] == "openai.shared"
    if os.environ.get("EDIT_REGISTRY"):
        assert cfg["schema_version"] == 5
        assert cfg["providers"]["models"]["openai.new"]["model"] == "new-edited"
    tm("new-window", "-d", "-t", "test:", "-n", "log", "-c", str(scratch), "/bin/sh", "-c", "cat requests.json; sleep 6")
    wait("log", "10-requests", '"model": "old"', f'"model": "{chosen}"')
    print("PASS real client and daemon, model routing switched only in the chat session", flush=True)


with contextlib.ExitStack() as stack:
    fixture = (REPO / "tests/fixtures/live-model-v4.toml").read_text()
    for name in ("PRIMARY", "LOCAL"):
        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Model))
        server.role = name.lower()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(server.shutdown)
        fixture = fixture.replace(name + "_PORT", str(server.server_port))
    (scratch / "config.toml").write_text(fixture)
    for binary in [ZC, TUI]:
        result = run(str(binary), "--version")
        (scratch / (binary.name + ".version")).write_text(result.stdout)
        with binary.open("rb") as stream:
            (scratch / (binary.name + ".sha256")).write_text(hashlib.file_digest(stream, "sha256").hexdigest() + "\n")
    log = stack.enter_context((scratch / "daemon.log").open("w"))
    proc = subprocess.Popen([str(ZC), "daemon", "--host", "127.0.0.1", "--port", "0"],
                            env=env, cwd=scratch, stdout=log, stderr=log)
    try:
        for _ in range(120):
            if socket.is_socket():
                break
            if proc.poll() is not None:
                raise RuntimeError("daemon exited before socket")
            time.sleep(0.1)
        assert socket.is_socket()
        listener = socket.stat()
        exercise()
        assert proc.poll() is None and os.path.samestat(listener, socket.stat())
    except subprocess.CalledProcessError as e:
        print(e.stderr)
        raise
    finally:
        if tmux_socket.exists():
            tm("kill-server", check=False)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
