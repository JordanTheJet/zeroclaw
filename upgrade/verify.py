"""Verify a private V4 rollback using only a disposable synthetic config."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import tomllib

if len(sys.argv) != 3 or not __debug__:
    raise SystemExit("python3 verify.py /path/to/v0.9.0/zeroclaw /path/to/candidate/zeroclaw")
old, candidate = [Path(arg).resolve(strict=True) for arg in sys.argv[1:]]
fixture = subprocess.check_output(
    ["git", "show", "f36933d439998c4cad30b2802c9b24c9ebc2eac0:tests/fixtures/live-model-v4.toml"]
).decode()
fixture = fixture.replace("PRIMARY_PORT", "42111").replace("LOCAL_PORT", "42112")
fixture = fixture.replace("schema_version = 4", "schema_version = 4 # released version")
fixture = fixture.replace('[providers.models.openai.old]', '# provider table\n[providers.models.openai.old]')
fixture = fixture.replace('model_provider = "openai.old"', 'model_provider = "openai.old" # agent selection')
fixture = fixture.replace('model = "old"', 'model = "old" # model setting')
fixture = fixture.replace('api_key = "test-key"', 'api_key = "test-key" # placeholder')
fixture += '\n[memory]\nbackend = "sqlite" # installation store\n[agents.research.memory]\nbackend = "sqlite" # research store\n'

with tempfile.TemporaryDirectory(prefix="v5-") as folder:
    root = Path(folder)
    config = root / "config.toml"
    backup = root / "config.toml.v4.backup"
    config.write_text(fixture)
    config.chmod(0o600)
    env = {"PATH": os.environ["PATH"], "LANG": "en_US.UTF-8",
           "ZEROCLAW_CONFIG_DIR": folder, "ZEROCLAW_DATA_DIR": str(root / "data"),
           "ZEROCLAW_SOCKET": str(root / "rpc")}

    def run(binary, *args, extra=None):
        return subprocess.run([binary, *args], cwd=root, env=env | (extra or {}),
                              text=True, capture_output=True, check=True, timeout=30).stdout.strip()

    def models(binary):
        return {name: json.loads(run(binary, "config", "get", f"agents.{name}.model_provider", "--json"))["value"]
                for name in ("research", "support")}

    print(run(old, "--version"))
    print(run(candidate, "--version"))
    print("Candidate SHA-256", hashlib.sha256(candidate.read_bytes()).hexdigest())
    original = models(old)
    assert config.read_text() == fixture
    print("V4 selections", original)
    run(candidate, "config", "migrate")
    saved = config.read_bytes()
    v5 = tomllib.loads(saved.decode())
    assert v5["schema_version"] == 5 and models(candidate) == original
    print("V5 selections", models(candidate))
    for key in ("openai.old", "openai.new", "openai.shared"):
        binding = v5["providers"]["models"][key]
        assert binding["provider"] in v5["providers"]["connections"]
        print(key, "->", binding["provider"], "->", binding["model"])
    assert v5["providers"]["models"]["openai.old"]["options"]["extract_text_tool_calls"] is False
    assert backup.read_bytes() == fixture.encode() and stat.S_IMODE(backup.stat().st_mode) == 0o600
    print("Backup", backup.name, "mode", oct(stat.S_IMODE(backup.stat().st_mode)))
    for note in ("released version", "provider table", "agent selection", "model setting",
                 "placeholder", "installation store", "research store"):
        assert saved.decode().count("# " + note) == fixture.count("# " + note) > 0
    print("Preserved comments", fixture.count("# "))
    run(candidate, "config", "migrate")
    assert config.read_bytes() == saved
    print("Repeated migration preserved SHA-256", hashlib.sha256(saved).hexdigest())
    run(candidate, "config", "set", "--no-interactive", "agents.research.model_provider", "openai.new",
        extra={"ZEROCLAW_providers__models__openai__old__api_key": "fixture-env-only"})
    assert "fixture-env-only" not in config.read_text()
    assert models(candidate) == {**original, "research": "openai.new"}
    print("Edited V5 selections", models(candidate))
    assert backup.read_text() == fixture
    config.write_bytes(backup.read_bytes())
    assert models(old) == original
    print("Restored V4 selections", models(old))
    print("PASS migration, parsing policy, comments, environment masking, private backup and downgrade")
