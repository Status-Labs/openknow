FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
      go build -trimpath -ldflags="-s -w" -o /out/openknow-server ./cmd/openknow-server \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/openknow-server /openknow-server
COPY LICENSE /LICENSE
# The web fonts are built into the binary; their license has to travel with them.
COPY internal/render/fonts/*-LICENSE.txt /licenses/
# A new volume mounted here inherits this ownership, so the server can write.
COPY --from=build --chown=nonroot:nonroot /out/data /data
WORKDIR /data
ENV OPENKNOW_ADDR=0.0.0.0:8484
EXPOSE 8484
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s CMD ["/openknow-server", "healthcheck"]
ENTRYPOINT ["/openknow-server"]
