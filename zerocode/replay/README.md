# Reproduce the ZeroCode terminal captures

Run these commands from a checkout of the source revision you want to test. Set `kit` to the absolute path of this folder. Use a fresh copy in a short path such as a temporary directory because Unix sockets have a path length limit. The script starts isolated copies of the daemon and the UI, records final terminal cells with tmux and sends requests only to synthetic providers on loopback. Captures, logs and temporary installation files remain under the kit folder. Only the rendered gallery and the synthetic request list belong in the PR.

Requirements are macOS on Apple Silicon, an available Rust toolchain, Python 3.11+, Swift, tmux at `/opt/homebrew/bin/tmux`, FFmpeg built with libx264 and ffprobe.

```sh
set -eu
revision="$(git rev-parse --short=10 HEAD)"
cargo build --locked -p zeroclaw -p zerocode --bin zeroclaw --bin zerocode --no-default-features --features zeroclaw/agent-runtime,zeroclaw/gateway
source_dir="$(pwd)"
run="$(mktemp -d)"
mkdir -p "$run/tests/fixtures" "$run/target/debug"
git show f36933d439998c4cad30b2802c9b24c9ebc2eac0:tests/fixtures/live-model-v4.toml > "$run/tests/fixtures/live-model-v4.toml"
cp "$source_dir/target/debug/zeroclaw" "$source_dir/target/debug/zerocode" "$run/target/debug/"
cd "$run"
env EDIT_REGISTRY=1 COLS=108 ROWS=36 python3 -B "$kit/check.py" > "$kit/compact.log"
env EDIT_REGISTRY=1 COLS=160 ROWS=50 python3 -B "$kit/check.py" > "$kit/wide.log"
compact="$(head -n 1 "$kit/compact.log" | cut -d' ' -f3)"
wide="$(head -n 1 "$kit/wide.log" | cut -d' ' -f3)"
sh "$kit/gallery.sh" "$compact" "$wide" "$revision" "$kit/gallery"
```

The fixture is pinned to the original combined candidate. It supplies three test profiles and dummy credentials. The harness verifies the V5 save, model selection, two provider requests, unchanged defaults, unchanged listener, and successful completion. Review the final output for privacy before publication. A failed assertion or missing frame invalidates that run.

Frames in the GIF and video are paced for reading. The final frame shows excerpts of the recorded chat and the JSON read from a second terminal. PNGs under `compact` and `wide` preserve the original terminal boundaries.
