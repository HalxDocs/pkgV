FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG PKGV_VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/HalxDocs/pkgV/internal/version.Version=${PKGV_VERSION}" -o /pkgv ./cmd/pkgv

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git nodejs npm python3 bubblewrap strace
COPY --from=build /pkgv /usr/local/bin/pkgv
ENTRYPOINT ["pkgv"]
CMD ["scan", "--help"]
