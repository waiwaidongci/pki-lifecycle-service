FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN go build -trimpath -ldflags='-s -w' -o /out/pkid ./cmd/pkid
FROM alpine:3.20
RUN adduser -D -u 10001 app
COPY --from=build /out/pkid /usr/local/bin/pkid
USER app
EXPOSE 8091
ENTRYPOINT ["/usr/local/bin/pkid"]
