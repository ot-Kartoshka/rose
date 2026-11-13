FROM ubuntu:rolling AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DROSE_BUILD_TESTS=OFF && \
    cmake --build build --parallel "$(nproc)"

FROM ubuntu:rolling AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libstdc++6 \
        libc6 && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/build/rose /usr/local/bin/rose
COPY --from=builder /src/build/rose_server /usr/local/bin/rose_server
COPY --from=builder /src/build/rose_client /usr/local/bin/rose_client


ENTRYPOINT ["/usr/local/bin/rose"]
CMD ["--help"]
