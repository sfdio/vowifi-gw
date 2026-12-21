#!/bin/sh
# Build and validate without a reader, a database mount or carrier registration.
set -eu
cd "$(dirname "$0")/.."
image=vowifid:hd-candidate
docker build --target hd -t "$image" .
docker run --rm --network none "$image" -version | grep -F 'pcsc=true amr-nb=true amr-wb=true'
docker run --rm --network none -e VOWIFID_AMRWB=0 "$image" -version | grep -F 'amr-wb=false'
docker run --rm --network none --entrypoint sing-box "$image" version
if [ "$#" -gt 0 ]; then
    cfg=$(cd "$1" && pwd)
    test -f "$cfg/config.yaml"
    docker run --rm --network none --mount "type=bind,src=$cfg,dst=/etc/vowifid,readonly" "$image" -check
else
    docker run --rm --network none "$image" -config /etc/vowifid/config.example.yaml -check
fi
