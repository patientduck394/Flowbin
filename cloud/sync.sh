#!/bin/bash
# The app lives in "radii-office deployment/flowbin" (edit it THERE); this copies it into public/ so the Worker can serve it,
# and copies the shared logic (store, entities, tools, workflows) into src/shared/ so outside agents run the very same tools.
set -e
cd "$(dirname "$0")"
SRC="../radii-office deployment"
rm -rf public && mkdir -p public
rsync -a "$SRC/flowbin/" public/
cp "$SRC/Keydown.js" public/Keydown.js
cp "$SRC/Flowbin App.png" "$SRC/Flowbin App.svg" public/ 2>/dev/null || true
cp _headers public/_headers
mkdir -p src/shared
for f in store entities tools workflows; do cp "$SRC/flowbin/$f.js" "src/shared/$f.js"; done
echo "synced $(find public -type f | wc -l | tr -d ' ') files"
