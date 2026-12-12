#!/bin/sh
set -eu
compact=$1
wide=$2
rev=$3
out=$4
cd "$(dirname "$0")"
builddir="render-$rev"
mkdir -p "$out/compact" "$out/wide" "$builddir"
swiftc -module-cache-path ./modules render.swift -o "$builddir/renderer"
"$builddir/renderer" "$compact" "$builddir/compact" compact "$rev"
"$builddir/renderer" "$wide" "$builddir/wide" wide "$rev"
cp frames.ffconcat "$builddir/compact/"
ffmpeg -nostdin -v error -f concat -safe 0 -i "$builddir/compact/frames.ffconcat" -filter_complex '[0:v]split=2[a][b];[a]palettegen=reserve_transparent=1:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle' -fps_mode vfr -loop 0 -final_delay 400 "$out/zerocode.gif"
ffmpeg -nostdin -v error -f concat -safe 0 -i "$builddir/compact/frames.ffconcat" -vf 'tpad=stop_mode=clone:stop_duration=4,fps=10' -t 29.2 -c:v libx264 -pix_fmt yuv420p -crf 15 -preset medium -movflags +faststart -an "$out/zerocode.mp4"
cp "$builddir"/compact/0*.png "$out"/compact/
cp "$builddir"/wide/0*.png "$out"/wide/
cp "$builddir"/compact/frame-11.png "$out"/requests.png
cmp "$compact"/requests.json "$wide"/requests.json
cp "$compact"/requests.json "$out"/requests.json
for asset in "$out"/zerocode.*; do
    ffprobe -v error -show_entries stream=width,height,duration,nb_frames -of json "$asset"
    ffmpeg -v error -nostdin -i "$asset" -f null -
done
