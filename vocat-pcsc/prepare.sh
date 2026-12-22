#!/bin/sh
# Assemble a separate source checkout, without building or starting VoCat.
set -eu
maintenance=2d0633bcaf1fc141148fbc714e8ceb38ef61e214
variant=${2:-receive}
case "$variant" in
    receive) base=$maintenance ;;
    duplex) base=90c508432acc45e45a580f4ee7cae89b7e624ec7 ;;
    *) echo "Expected receive or duplex" >&2; exit 2 ;;
esac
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
if [ "$variant" = duplex ]; then
    # Keep the native two-way voice implementation of this base. Bring
    # across only the newer web dependency files, data fix and AMR parser.
    git -C "$out" fetch --depth=1 origin "$maintenance"
    test "$(git -C "$out" rev-parse FETCH_HEAD)" = "$maintenance"
    git -C "$out" checkout "$maintenance" -- web/package.json web/package-lock.json web/pnpm-lock.yaml \
        internal/device/data.go internal/vowifi/ims/incoming_amr.go
    git -C "$out" apply --index --include=Dockerfile.pcsc-hd --include=internal/server/call_media_api.go \
    --include=internal/vowifi/carrier_compat.go --include='internal/vowifi/nekoko*' \
    --include='internal/vowifi/ims/amr_wb*.go' --include=internal/vowifi/ims/hd_media_test.go \
    --include=internal/vowifi/ims/wideband_media.go --include=scripts/nekoko_profiles.py \
    --include=web/public/hd-capture.js --include=web/test/hdCapture.test.mjs \
    --include=web/src/components/calls/LiveVoice.tsx "$here/vocat-hd.patch"
    git -C "$out" apply --check --index "$here/duplex.patch"
    git -C "$out" apply --index "$here/duplex.patch"
else
    git -C "$out" apply --check --index "$here/vocat-hd.patch"
    git -C "$out" apply --index "$here/vocat-hd.patch"
fi
cp "$root/LICENSE" "$out/LICENSES/vowifi-gw-MIT.txt"
cp "$root/$registry/LICENSE" "$out/LICENSES/ios-carrier-profiles-MIT.txt"
python3 "$out/scripts/nekoko_profiles.py" "$root/$registry" "$out/internal/vowifi/nekoko.json"
git -C "$out" add -f LICENSES/vowifi-gw-MIT.txt LICENSES/ios-carrier-profiles-MIT.txt internal/vowifi/nekoko.json
git -C "$out" diff --cached --check
echo "Prepared VoCat research sources under $out. No build or service started."
