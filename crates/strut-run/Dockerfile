# The secure binary, and nothing else: no shell, no libc, no package manager.
# Build from the root of the repo with the package (docs/PACKAGES.md), which has
# this one as `strut-rs`:
#
#   docker build -f strut-rs/crates/strut-run/Dockerfile \
#     --build-arg RUNNER=strut-run-<package> -t strut-run .
#
# RUNNER is the program to build. Alone, this repo has only `strut-run`, which
# has no package in it.
#
# Run it with a read-only root, no capabilities and one writable folder:
#
#   docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
#     -v strut-run-data:/data -v ./config:/config:ro strut-run run /config/config.json

FROM rust:1.97.1-alpine@sha256:3c38f3f82c2f3d73da3b38e18d279393a04cb43ddded0e35088a8c3324d40900 AS build
# aws-lc, the cryptography under rustls, is C.
RUN apk add --no-cache musl-dev cmake make gcc g++ linux-headers
WORKDIR /src
COPY . .
ARG TARGETARCH
ARG RUNNER
# The caches outlive a build, so the binary is copied out of them. Cargo goes by
# file times, and could take another checkout's build of our crates for this one:
# `touch` makes it compile ours again.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=strut-run-$TARGETARCH \
    find . -path ./target -prune -o -name '*.rs' -exec touch {} + \
    && cargo build --release --locked -p "${RUNNER:?which one, e.g. strut-run}" \
    && install -D "target/release/$RUNNER" /out/strut-run
# A new volume takes the owner and the mode of the folder it is mounted on.
RUN mkdir -p /volumes/data /volumes/runner && chmod 700 /volumes/data

FROM scratch
COPY --from=build /out/strut-run /strut-run
COPY --from=build --chown=65532:65532 /volumes/ /
USER 65532:65532
# It ends the runs someone asked for first. Docker's default of 10 s is too
# short: use `stop_grace_period: 110s`.
STOPSIGNAL SIGTERM
ENTRYPOINT ["/strut-run"]
CMD ["run", "/config/config.json"]
