# Built by GoReleaser (dockers_v2 in .goreleaser.yaml), which puts the binaries
# it has already built in the context, as <os>/<arch>/bwbackup.

# The final image has no shell to create the directories with.
FROM --platform=$BUILDPLATFORM busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028 AS dirs
RUN mkdir -p /out/backups /out/config && chmod 700 /out/backups /out/config

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/bwbackup /usr/bin/bwbackup
COPY --from=dirs --chown=65532:65532 /out/ /
# /config holds the device identifier Bitwarden knows this installation by.
ENV BWBACKUP_OUTPUT_DIR=/backups BWBACKUP_CONFIG_DIR=/config
WORKDIR /backups
ENTRYPOINT ["/usr/bin/bwbackup"]
