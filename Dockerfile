FROM node:22-alpine AS frontend
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM golang:1.26-alpine AS backend
RUN apk add --no-cache gcc musl-dev
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=frontend /app/frontend/build ./frontend/build
RUN CGO_ENABLED=1 go build -o passwd-server ./cmd/passwd-server && \
    go build -o passwd ./cmd/passwd && go build -o passwd-mcp ./cmd/passwd-mcp

FROM alpine:3.22
WORKDIR /app
COPY --from=backend /app/passwd-server /app/passwd /app/passwd-mcp ./
RUN mkdir -m 0700 /var/lib/passwd-page
EXPOSE 8080
CMD ["./passwd-server", "-db", "/var/lib/passwd-page/data.db"]
