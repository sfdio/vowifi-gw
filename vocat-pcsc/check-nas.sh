#!/bin/sh
# Non-destructive NAS prerequisites. No APDU, registration, container start,
# network request, private configuration dump or access to the live database.
set -eu
cd "$(dirname "$0")"
missing=0
source_dir=source
port=17575
if [ "${1:-}" = duplex ]; then
    source_dir=duplex-source
    port=17576
    export COMPOSE_FILE=compose.yaml:compose.duplex.yaml VOCAT_UI_PORT=17576
fi
check() {
    name=$1
    shift
    if "$@" >/dev/null 2>&1; then
        printf 'OK    %s\n' "$name"
    else
        printf 'CHECK %s\n' "$name"
        missing=1
    fi
}
case "$(uname -m)" in
    aarch64|x86_64) echo "OK    CPU architecture" ;;
    *) echo "CHECK This configuration targets amd64 or arm64"; missing=1 ;;
esac
check "Linux" test "$(uname -s)" = Linux
check "Host PC/SC socket /run/pcscd/pcscd.comm" test -S /run/pcscd/pcscd.comm
check "TUN device /dev/net/tun" test -c /dev/net/tun
check "Docker engine" docker info
check "Compose v2" docker compose version
check "Compose file" docker compose --profile egress config --quiet
check "Patched VoCat source" test -f "$source_dir"/Dockerfile.pcsc-hd
check "Local upstream license" cmp LICENSE "$source_dir"/LICENSE
check "Generated carrier configuration" python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))' "$source_dir/internal/vowifi/nekoko.json"
if command -v ss >/dev/null 2>&1; then
    if ! listeners=$(ss -H -ltn "sport = :$port" 2>&1); then
        echo "CHECK Cannot read listening ports"
        missing=1
    elif [ -n "$listeners" ]; then
        echo "CHECK TCP port $port is in use or the check failed"
        missing=1
    else
        echo "OK    TCP port $port"
    fi
fi
exit "$missing"
