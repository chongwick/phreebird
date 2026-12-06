# PHP build + fuzz/repro environment for phreebird.
# Build:  docker build -t phreebird/phpdock:latest .
# Run:    docker run -d --name phpbuild \
#             -v "$PWD":/work -w /work \
#             phreebird/phpdock:latest sleep infinity
FROM ubuntu:22.04

ARG DEBIAN_FRONTEND=noninteractive

# PHP build dependencies (matches the original chongwick/phpdock:latest layer).
RUN apt-get update && apt-get upgrade -y && \
    apt-get install -y --no-install-recommends \
      build-essential make g++ bison flex clang clang-format autoconf re2c \
      pkg-config git curl wget vim tmux zip sudo python3 ca-certificates \
      libxml2-dev libsqlite3-dev libpng-dev libonig-dev libssl-dev \
      libbz2-dev libcurl4-openssl-dev libenchant-2-dev libgmp-dev libldap-dev \
      libedit-dev libmm-dev libsnmp-dev libsodium-dev libzip-dev libxslt-dev \
      libwebp-dev libjpeg-dev libfreetype-dev libpq-dev \
      sqlite3 php8.1-dev php-pear php-opcache \
      gcovr lcov valgrind && \
    rm -rf /var/lib/apt/lists/*

# Extra tooling: compiler cache, debugger, DWARF struct inspector.
RUN apt-get update && \
    apt-get install -y --no-install-recommends ccache gdb dwarves && \
    rm -rf /var/lib/apt/lists/*

RUN pecl install ast && \
    echo "extension=ast.so" >> /etc/php/8.1/cli/php.ini

RUN useradd -m phpfuzz && \
    echo "phpfuzz:phpfuzz" | chpasswd && \
    usermod -aG sudo phpfuzz && \
    mkdir -p /home/phpfuzz/WorkSpace /work && \
    chown -R phpfuzz /home/phpfuzz/WorkSpace /work

USER phpfuzz
WORKDIR /work
CMD ["sleep", "infinity"]
