#!/bin/sh
set -eu

mkdir -p /data /run/pcscd

# Reuse an externally mounted pcscd socket (host or shared hardware container)
# when present; otherwise start pcscd locally inside this container.
if [ ! -S /run/pcscd/pcscd.comm ]; then
  echo "[entrypoint] starting local pcscd..."
  pcscd --disable-polkit
fi

exec /usr/local/bin/vowifi-gw
