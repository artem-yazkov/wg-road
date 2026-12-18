FROM rust:1.86.0-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        iproute2 \
        iputils-ping \
        strace \
        nftables \
        curl \
        tini \
        libmicrohttpd-dev \
        wireguard-tools \
        iperf3 \
        python3 \
        rpm \
        musl-tools \
        ca-certificates \
        cmake \
        make \
        gcc \
        libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/wg-road
COPY . .
# The repository uses the root Cargo workspace. Inside this standalone Docker
# build context, install a local workspace manifest for the wg-road crates.
COPY harness/docker-workspace.toml Cargo.toml

# Fetch all workspace dependencies, including dev-dependencies and the musl
# target, at image build time. The test containers then run fully offline so
# cargo cannot stall on crates.io network access during unit/clippy tests.
RUN cargo fetch --locked \
    && cargo fetch --locked --target x86_64-unknown-linux-musl
ENV CARGO_NET_OFFLINE=true

RUN rustup target add x86_64-unknown-linux-musl \
    && rustup component add rustfmt clippy

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --parallel \
    && bash harness/scripts/build-static.sh \
    && bash harness/scripts/build-rpm.sh \
    && ls -l dist build build/static build/wg-client-rust build/wg-server-rust build/wg-road build/wg-client-c build/wg-server-c

CMD ["bash", "harness/scripts/test-unit.sh"]
