# Build stage. The image is built for linux/amd64 (Azure App Service).
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
COPY site ./site
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o web .

FROM scratch
COPY --from=build /src/web /web
USER 65534:65534
EXPOSE 8080
ENV WEB_ADDR=:8080
ENTRYPOINT ["/web"]
