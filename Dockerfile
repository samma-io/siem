FROM golang:1.22-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /siem .

FROM golang:1.22-alpine AS test
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
CMD ["go", "test", "./..."]

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN adduser -D samma
WORKDIR /app
COPY --from=builder /siem /app/siem
RUN chown -R samma:samma /app
USER samma
EXPOSE 8080
CMD ["/app/siem"]
