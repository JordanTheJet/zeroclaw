# Extra supervised session checks

These are additional probes for [the live-switch revision](https://github.com/zeroclaw-labs/zeroclaw/commit/21d75e15052628478ba4c9f39ffb6ccf1361e312). Each case starts its own temporary installation with synthetic profiles, loopback providers and the actual daemon. They reuse the CLI regression harness from that revision. The two [recorded result files](multi.txt) and [competing-write transcript](pending.txt) give the binary hash for reproducibility.

| Check | Observation |
| --- | --- |
| Cancel mid-stream | Research moved from pending to applied on the same revision and session. The next prompt succeeded before the old endpoint was released. Support still completed one approved read. |
| Keep a session override | The pinned session stayed on old. The inheriting session and a new Research session used new. |
| Share a fallback | Support’s primary returned HTTP 503. After the registry edit, both Research and Support’s fallback used the revised model. |
| Edit with two inheriting sessions | The idle session reported applied while the streaming one was pending. An identical save advanced global publication to revision 2 and retained both original session receipts for revision 1. Both sessions eventually used new. |
| Replace a pending choice twice | Three different saves during one turn progressed from revision 1 to 3. An unknown fourth choice was refused with -32602. The file, pending receipt and published revision stayed intact. The next prompt used the last valid selection once. |

From the live-switch checkout, with Python 3.11+ and the built binary at `target/debug/zeroclaw`, set `EVIDENCE` to this directory and run the scripts below.

```sh
python3 -B "$EVIDENCE/cancel_probe.py"
python3 -B "$EVIDENCE/supersede_probe.py"
```

These logs contain the successful runs. An early test that started multiple fresh binary copies during compilation timed out before any provider requests. The final probes use the existing build, verify its digest before and after and keep data and sockets in separate temporary directories.
