FROM debian:bookworm-slim AS download
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && mkdir /out
RUN set -eu; \
    arch="$TARGETARCH"; \
    case "$arch" in \
      amd64) digest=735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef ;; \
      arm64) digest=93eb704158172adbc85b44670a3dc547db43efd4613a99400e84fdc079de7578 ;; \
      *) echo "Unsupported sing-box architecture: $arch" >&2; exit 1 ;; \
    esac; \
    name="sing-box-1.14.10-linux-$arch"; \
    curl -fsSL --retry 3 -o /tmp/sb.tgz "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/$name.tar.gz"; \
    echo "$digest  /tmp/sb.tgz" | sha256sum -c -; \
    tar -xzf /tmp/sb.tgz -C /out --strip-components=1 "$name/sing-box"; \
    /out/sing-box version

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=download /out/sing-box /usr/local/bin/sing-box
COPY example.json /tmp/example.json
RUN sing-box check -c /tmp/example.json
USER 65534:65534
ENTRYPOINT ["sing-box"]
