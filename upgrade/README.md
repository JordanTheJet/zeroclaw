# Migrate V4 to V5 and restore V4

Run from the registry checkout with Python 3.11+ on Unix, a v0.9.0 binary and a candidate build. The script reads a synthetic fixture from the earlier combined commit, which must be available in local Git history. It creates an isolated configuration and data directory and a private socket path. No personal installation is modified.

```sh
python3 /path/to/upgrade/verify.py /path/to/v0.9.0/zeroclaw target/debug/zeroclaw
```

[Registry result](registry-clean.txt) · [Live-switch result](live-clean.txt) · [Verification script](verify.py)

Check the two initial selections against the V5 and restored V4 selections. The script checks strict parsing, all nine comments, mode 0600, unchanged bytes on a second migration, the absence of an environment-only value and the first backup surviving an additional edit. The V5-only edit is intentionally absent after restoration.
