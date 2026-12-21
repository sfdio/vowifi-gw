#!/bin/sh
# Assemble a separate source checkout, without building or starting VoCat.
set -eu
base=2d0633bcaf1fc141148fbc714e8ceb38ef61e214
here=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
root=$(dirname "$here")
registry=core/internal/vowifi/carrier/data
out=$1
if [ -e "$out" ]; then echo "Choose a new, empty path for the checkout" >&2; exit 1; fi
test "$(git -C "$root" rev-parse HEAD:$registry)" = 0f484b21e4ed83c81d9d17f00c52d65fcbc1b8c9
git -C "$root" diff --quiet HEAD -- "$registry" LICENSE
python3 -c 'import yaml'
git init -q "$out"
git -C "$out" remote add origin https://github.com/MengMengCode/VoCat.git
git -C "$out" fetch --depth=1 origin "$base"
git -C "$out" checkout -q --detach "$base"
test "$(git -C "$out" rev-parse HEAD)" = "$base"
cmp "$out/LICENSE" "$here/LICENSE"
cmp "$out/NOTICE" "$here/NOTICE"
git -C "$out" apply --check --index "$here/vocat-hd.patch"
git -C "$out" apply --index "$here/vocat-hd.patch"
cp "$root/LICENSE" "$out/LICENSES/vowifi-gw-MIT.txt"
cp "$root/$registry/LICENSE" "$out/LICENSES/ios-carrier-profiles-MIT.txt"
python3 "$out/scripts/nekoko_profiles.py" "$root/$registry" "$out/internal/vowifi/nekoko.json"
git -C "$out" add -f LICENSES/vowifi-gw-MIT.txt LICENSES/ios-carrier-profiles-MIT.txt internal/vowifi/nekoko.json
git -C "$out" diff --cached --check
echo "Prepared VoCat research sources under $out. No build or service started."
