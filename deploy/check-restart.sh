#!/bin/sh
# Use an isolated disposable volume and a random loopback port.
set -eu
image=${1:-passwd-page:local}
volume=$(docker volume create)
cid=
cleanup() {
  if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null; fi
  docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT
start() {
  cid=$(docker run -d -p 127.0.0.1::8080 -v "$volume:/var/lib/passwd-page" "$image")
  for attempt in $(seq 1 30); do
    if docker exec "$cid" wget -q -O /dev/null http://127.0.0.1:8080/health; then return; fi
    sleep 1
  done
  exit 1
}
cli() {
  docker exec -i -e PASSWD_SERVER=http://127.0.0.1:8080 "$cid" /app/passwd "$@"
}
start
unread=$(printf 'unread' | cli create)
burned=$(printf 'burned' | cli create)
reusable=$(printf 'reusable' | cli create --no-burn)
test "$(cli get "$burned")" = burned
test "$(cli get "$reusable")" = reusable
docker exec "$cid" sh -ec 'for file in /var/lib/passwd-page/data.db*; do test "$(stat -c %a "$file")" = 600; done'
docker stop "$cid" >/dev/null
docker rm "$cid" >/dev/null
cid=
start
test "$(cli get "$unread")" = unread
test "$(cli get "$reusable")" = reusable
if cli get "$burned" >/dev/null 2>&1; then exit 1; fi
echo "Restart and persistent volume checks passed."
