# The gateway, its dashboard and the verifiers. README.md, "Containers", says
# how to run it.
FROM docker.io/library/rust:1.85.1-alpine3.21@sha256:4333721398de61f53ccbe53b0b855bcc4bb49e55828e8f652d7a8ac33dd0c118 AS build
RUN apk add --no-cache musl-dev=~1.2.5
WORKDIR /src
COPY . .
RUN CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked \
      -p agent-os-gateway -p agent-os-audit-log -p agent-os-compliance-export --bins \
    && scripts/third-party-licenses.sh "$(rustc --print host-tuple)" > THIRD-PARTY-LICENSES

# No shell and no package manager: only certificates, time zones and a user.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /src/target/release/agenttaint-gateway /src/target/release/agenttaint-verify \
  /src/target/release/agenttaint-verify-bundle /usr/local/bin/
COPY --from=build /src/LICENSE /src/THIRD-PARTY-LICENSES /usr/share/doc/agenttaint/
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/agenttaint-gateway"]
