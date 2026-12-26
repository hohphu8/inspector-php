# PHP runtime image with inspector.so compiled for PHP 8.2, 8.3, 8.4, or 8.5
ARG PHP_VERSION=8.4
FROM ubuntu:24.04

ARG PHP_VERSION=8.4
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    software-properties-common \
    ca-certificates \
    && add-apt-repository -y ppa:ondrej/php \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        ninja-build \
        autoconf \
        libsqlite3-dev \
        php${PHP_VERSION}-cli \
        php${PHP_VERSION}-dev \
        php${PHP_VERSION}-curl \
        php${PHP_VERSION}-sqlite3 \
        php${PHP_VERSION}-redis \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY core/ ./core/
COPY daemon/ ./daemon/
COPY cli/ ./cli/
COPY benchmarks/ ./benchmarks/
COPY ext/ ./ext/
COPY bin/inspector-doctor /usr/local/bin/inspector-doctor

RUN cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --target inspector_core \
    && cd ext \
    && rm -f *.dep *.lo *.o *.la \
    && phpize${PHP_VERSION} --clean >/dev/null 2>&1 || true \
    && phpize${PHP_VERSION} \
    && ./configure --enable-inspector --with-php-config=php-config${PHP_VERSION} --with-inspector-core-dir=/src/build/core \
    && make -j"$(nproc)" \
    && make install \
    && chmod +x /usr/local/bin/inspector-doctor \
    && ln -sf /usr/bin/php${PHP_VERSION} /usr/local/bin/php

WORKDIR /app
COPY examples/demo/ /app/

CMD ["php", "-S", "0.0.0.0:8080", "-t", "/app/gateway", "/app/gateway/index.php"]
