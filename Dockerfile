# Multi-stage Dockerfile for inspectord (daemon + CLI + Web UI)
FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY core/ ./core/
COPY daemon/ ./daemon/
COPY cli/ ./cli/
COPY benchmarks/ ./benchmarks/

RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --target inspectord inspector-dump

FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libsqlite3-0 \
    libstdc++6 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/inspectord
COPY --from=builder /src/build/daemon/inspectord /usr/local/bin/inspectord
COPY --from=builder /src/build/cli/inspector-dump /usr/local/bin/inspector-dump
COPY ui/ /opt/inspectord/ui/

RUN mkdir -p /var/run/inspectord /var/lib/inspectord

EXPOSE 9090
ENTRYPOINT ["/usr/local/bin/inspectord"]
CMD ["--socket", "/var/run/inspectord/inspector.sock", "--db", "/var/lib/inspectord/inspector.db", "--http", "0.0.0.0:9090", "--ui-dir", "/opt/inspectord/ui"]
