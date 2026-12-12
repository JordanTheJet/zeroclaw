# Change one agent's default while it streams

[Watch the recorded CLI and RPC events](live-switch.gif) · [Read the complete trace](live-switch.png) · [Compare the two layers](registry-comparison.png) · [Compare V4](v4-comparison.png)

The test starts a real ZeroClaw daemon with the [synthetic V4 fixture](https://github.com/zeroclaw-labs/zeroclaw/blob/21d75e15052628478ba4c9f39ffb6ccf1361e312/tests/fixtures/live-model-v4.toml) and two loopback providers. Research holds an open stream on `old`. Support A waits for a file-read approval. A second Support session completes a turn while the CLI changes Research’s default.

| Binary | CLI and second Support turn | Next model | Original test | Recorded events |
| --- | --- | --- | --- | --- |
| V4 `df0243849a` | Busy after 3.18 s | old | [stdout](v4-unmodified.txt) | [JSON](v4.json) · [stdout](v4-observed.txt) |
| V5 registry `db50b7e45b` | Busy after 3.11 s | old | [stdout](busy-unmodified.txt) | [JSON](busy.json) · [stdout](busy-observed.txt) |
| V5 with live edits `21d75e1505` | Success in 0.13 s | new | [stdout](live-unmodified.txt) | [JSON](live.json) · [stdout](live-observed.txt) |

These are individual observations on macOS arm64 with synthetic traffic. The GIF replays recorded events at a slower pace for readability. It shows the test trace. Each displayed time is measured from the first approval request. The CLI and second Support turn use the test’s own timer, which starts after the first stream opens. The unmodified test ran separately. It measured 3.10 s for V4, 3.15 s for the V5 registry and 0.16 s for V5 with live edits. The JSON files identify the exact commits, binary digests and test inputs for the recordings.

The recording saw revision 1 pending while Research was streaming. The test held the original stream past the three-second busy timeout and checked the saved selection before releasing it. The old reply finished once, the approved read returned one result, and the session then reported `applied_live`. Only the local provider received Research’s next prompt. The daemon epoch and RPC listener were unchanged, all three existing sessions responded, and a new client connected.

## Reproduce the checks

Use Python 3.11+ on Unix. From each source revision, build its binary with `cargo build --locked -p zeroclaw --bin zeroclaw --no-default-features --features agent-runtime,gateway`. Run the [same test](https://github.com/zeroclaw-labs/zeroclaw/blob/21d75e15052628478ba4c9f39ffb6ccf1361e312/scripts/dev/test_live_model_switch.py) and fixture from the live candidate checkout against all three binaries. Use `--expect busy` for the two controls.

```sh
python3 scripts/dev/test_live_model_switch.py target/debug/zeroclaw --expect live
```

[record.py](record.py) adds timestamp observations in memory. It verifies the test and fixture digests, checks that removing the observer calls recovers the original syntax tree, then runs the same assertions. It saves only selected event fields and digests. No operator files or external provider accounts are needed.

From the same checkout, point `MEDIA` to a **copy** of this directory and set `REGISTRY_BIN` and `LIVE_BIN` to the matching binaries. A new run replaces the corresponding JSON files in that copy.

```sh
python3 -B "$MEDIA/record.py" "$REGISTRY_BIN" --expect busy --revision db50b7e45b47c420a5d1bba4b655f264f064a49c
python3 -B "$MEDIA/record.py" "$LIVE_BIN" --expect live --revision 21d75e15052628478ba4c9f39ffb6ccf1361e312
```

For the optional V4 control, use `--expect busy` with revision `df0243849a40ebf479281244927eee74549d4c1e` and save the resulting `busy.json` as `v4.json` before recording the registry control. On macOS with Swift and FFmpeg installed, run `bash replay.sh` in the copy to render the observed events. [SHA-256 manifest](SHA256SUMS) covers the original media, evidence and scripts.
