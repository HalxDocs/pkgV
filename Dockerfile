FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /pkgv ./cmd/pkgv

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git nodejs npm python3 bubblewrap strace
COPY --from=build /pkgv /usr/local/bin/pkgv
ENTRYPOINT ["pkgv"]
CMD ["scan", "--help"]
