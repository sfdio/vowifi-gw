#!/bin/sh
# Always isolate the two-way evaluation from the receive-only database.
set -eu
cd "$(dirname "$0")"
export VOCAT_UI_PORT=17576
case "${1:-}" in
    prepare)
        sh prepare.sh ./duplex-source duplex
        python3 verify.py duplex
        ;;
    check)
        python3 verify.py duplex
        sh check-nas.sh duplex
        ;;
    "")
        echo "Usage: sh duplex.sh prepare | check | <docker compose arguments>" >&2
        exit 2
        ;;
    *)
        exec docker compose -p vocat-pcsc-duplex -f compose.yaml -f compose.duplex.yaml "$@"
        ;;
esac
