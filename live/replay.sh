#!/usr/bin/env bash
# Run from the directory containing the recorded JSON and render.swift.
# Requires macOS Swift and ffmpeg. The demo is intentionally paced for reading.
set -euo pipefail
swiftc -module-cache-path swift-cache render.swift -o render
if test -f v4.json; then
  ./render --v4
fi
./render
cp frame-12.png live-switch.png
cat > frames.txt <<'FRAMES'
ffconcat version 1.0
file frame-02.png
duration 1.4
file frame-03.png
duration 0.8
file frame-04.png
duration 0.88
file frame-05.png
duration 0.92
file frame-06.png
duration 1.6
file frame-07.png
duration 0.92
file frame-08.png
duration 0.88
file frame-09.png
duration 0.88
file frame-10.png
duration 1.04
file frame-11.png
duration 1.2
file frame-12.png
FRAMES
ffmpeg -hide_banner -loglevel error -nostdin -y -f concat -i frames.txt \
  -filter_complex '[0:v]scale=1344:1065:flags=lanczos,split[a][b];[a]palettegen=reserve_transparent=1[p];[b][p]paletteuse=dither=none' \
  -fps_mode passthrough -loop 0 -final_delay 430 live-switch.gif
