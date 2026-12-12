# ZeroCode provider registry and session selection

[Replay the 29-second GIF](zerocode.gif) · [Download the MP4](zerocode.mp4) · [See the two requests](requests.png) · [Read the captured JSON](requests.json)

I opened the provider registry, changed the model behind `openai.new` from `new` to `new-edited` and saved with Ctrl+S. ZeroCode first confirmed the save while the application status was still unknown. Reopening showed the reload notice, the edited model, no pending edits and masked credentials.

I sent a first message as Research, chose `openai.new` with `/model-provider`, then sent a second message in the same conversation. The two local test endpoints logged exactly one request for `old` and one for `new-edited`, in order. The saved agent defaults for Research and Support stayed unchanged. This test exercises explicit session selection. Changing an agent default during a live turn has a separate CLI test.

| Observed state | 108 × 36 | 160 × 50 |
| --- | --- | --- |
| Pending model edit | [Compact](compact/04-draft.png) | [Wide](wide/04-draft.png) |
| Original registry | [Compact](compact/04-editor.png) | [Wide](wide/04-editor.png) |
| Masked connection | [Compact](compact/04-masked.png) | [Wide](wide/04-masked.png) |
| Reopened model and reload notice | [Compact](compact/04-reopened.png) | [Wide](wide/04-reopened.png) |
| Save confirmation | [Compact](compact/04-saved.png) | [Wide](wide/04-saved.png) |
| First reply | [Compact](compact/06-before.png) | [Wide](wide/06-before.png) |
| Session command | [Compact](compact/06-command.png) | [Wide](wide/06-command.png) |
| Selected model | [Compact](compact/07-picked.png) | [Wide](wide/07-picked.png) |
| Switch confirmation | [Compact](compact/08-switched.png) | [Wide](wide/08-switched.png) |
| Both replies | [Compact](compact/09-after.png) | [Wide](wide/09-after.png) |

The replay uses actual ANSI cells captured with `tmux capture-pane -e -p` at 108 × 36. Each step pauses for reading. Captions are outside the terminal. The last frame pairs the first eleven rows of the chat with the JSON output of `cat requests.json` from that same run. Both screenshot galleries show the full terminal. I used fresh synthetic conversations for each width, with displayed session prefixes `5197d9c` and `dfb7098`. The remaining short IDs and loopback ports belong to disposable test processes.

## Reproduce the check

[Capture and render both terminal sizes](replay/README.md)

Use [the registry and client source](https://github.com/zeroclaw-labs/zeroclaw/commit/db50b7e45b47c420a5d1bba4b655f264f064a49c) and [the synthetic V4 fixture](https://github.com/zeroclaw-labs/zeroclaw/blob/f36933d439998c4cad30b2802c9b24c9ebc2eac0/tests/fixtures/live-model-v4.toml). The test used macOS arm64, English, tmux 3.6b and two isolated loopback Responses endpoints. Each endpoint returned the model name it received. Use a separate configuration directory for each width.

1. Build the matching binaries with `cargo build --locked -p zeroclaw -p zerocode --bin zeroclaw --bin zerocode --no-default-features --features zeroclaw/agent-runtime,zeroclaw/gateway`.
2. Point PRIMARY_PORT and LOCAL_PORT in the test fixture at the two test endpoints. Launch the daemon and ZeroCode against the same isolated directory and RPC socket.
3. In Config, filter for `registry`, open Provider registry (JSON), edit the `openai.new` model field, press Ctrl+S and reopen it. Inspect the masked connection.
4. In a fresh ZeroCode chat for Research, request the first reply, use `/model-provider` to choose `openai.new`, press Enter and request the second reply. Compare both replies to the server log. Confirm both saved agent defaults, the daemon process and the RPC listener remain unchanged.

The daemon reported `zeroclaw 0.9.0 (v0.9.0-539-gdb50b7e45b)`. The UI version label comes from the package version.

| Binary | SHA-256 |
| --- | --- |
| zeroclaw | `3d413d5b6a588550dbe615806df6a451194ae8bdeac990eec812ba86b65f8d16` |
| zerocode | `9a3a9bb1c16212e4ad86a421e63b64d43da98201c7f98eb312eddc6957900a0f` |
