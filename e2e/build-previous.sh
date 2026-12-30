#!/bin/sh
# Build v3.0.3 from a pinned tree. Never bind to a public interface.
set -eu
dest=$(mktemp -d)
git archive 73b7c658bba063a6192f979b463e8a96992d08c9 | tar -x -C "$dest"
cd "$dest"
go build -o passwd ./cmd/passwd
# Preserve the old router, store and lifecycle. Substitute a loopback listener
# and placeholder index because these tests use only the historical API.
mkdir -p frontend/build
echo 'compatibility fixture' > frontend/build/index.html
python3 - <<'PY'
from pathlib import Path
server = Path("internal/server/server.go")
source = server.read_text()
assert source.count("return s.httpServer.ListenAndServe()") == 1
server.write_text(source.replace('"net/http"', '"net"\n    "net/http"').replace(
    "return s.httpServer.ListenAndServe()", """
    ln, err := net.Listen("tcp", "127.0.0.1:0")
    if err != nil { return err }
    slog.Info("server listening", "addr", ln.Addr().String())
    return s.httpServer.Serve(ln)"""))
PY
go build -o passwd-server ./cmd/passwd-server
printf '%s\n' "$dest"
