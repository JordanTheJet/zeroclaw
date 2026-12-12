# V5 registry editor round trip

This functional check exercises the Web source at `db50b7e45b47c420a5d1bba4b655f264f064a49c` with React's test renderer, the editor's normal HTTP client, two real daemon processes in succession and a synthetic provider on loopback. It verifies the component's rendered controls and data flow. Desktop and mobile layout checks need a browser.

## Run it

Use an isolated Unix checkout at the revision above, Python 3.11+, Node 24 with npm and the repository's Rust toolchain. Save `roundtrip.py` and `editor.mjs` together in a folder called `proof` outside the checkout. From the checkout root, run these commands.

```sh
git checkout --detach db50b7e45b47c420a5d1bba4b655f264f064a49c
cargo build --locked -p zeroclaw --bin zeroclaw --no-default-features --features agent-runtime,gateway
npm ci --prefix web --ignore-scripts
cargo run --locked -p xtask --bin web -- gen-api
python3 -B ../proof/roundtrip.py > ../proof/result.json
```

The script verifies the Web tree and the binary revision. It uses only the session helper and the synthetic V4 fixture from `f36933d439998c4cad30b2802c9b24c9ebc2eac0`. If they are absent from the current checkout, the script reads both files from that earlier commit with `git show` and checks their SHA-256 digests. That commit must be available locally. The script creates a new synthetic credential at run time. Its output excludes the credential and configuration paths. The daemon configuration and loopback provider are temporary.

## What passes

1. Two instances of `ProviderRegistryEditor` load the exact dotted key `openai.old`. The first saves `web.edited.v5` through **Save registry**. The endpoint returns HTTP 200 and the editor displays the new value.
2. The second instance attempts a stale write. The endpoint returns HTTP 400. The draft survives and the editor offers **Reload registry**. The transcript summarizes the error text.
3. Reload recovers the saved model. The **Connections** view masks every synthetic key. Both agent selections and sibling model settings survive.
4. A fresh daemon loads the saved V5 file. A newly mounted editor reports the persisted model. One prompt reaches the loopback provider with that model and the original synthetic credential.

The expected final field in `result.json` is `"result": "PASS"`. The binary digest identifies the tested build. Different local build settings can change it.
