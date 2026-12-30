#!/bin/sh
# Use an isolated disposable volume and a random loopback port.
set -eu
image=${1:-passwd-page:local}
volume=$(docker volume create)
receipts=
cid=
cleanup() {
  if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null; fi
  if [ -n "$receipts" ]; then docker volume rm "$receipts" >/dev/null; fi
  docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT
receipts=$(docker volume create)
start() {
  cid=$(docker run -d -p 127.0.0.1::8080 -v "$volume:/var/lib/passwd-page" \
    -v "$receipts:/receipts" "$image")
  for attempt in $(seq 1 30); do
    if docker exec "$cid" wget -q -O /dev/null http://127.0.0.1:8080/ready; then return; fi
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
revoked=$(printf 'revoked' | cli create --receipt /receipts/before)
cli revoke --receipt /receipts/before
reusable=$(printf 'reusable' | cli create --no-burn --receipt /receipts/after)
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
if cli get "$revoked" >/dev/null 2>&1; then exit 1; fi
cli revoke --receipt /receipts/after
if cli get "$reusable" >/dev/null 2>&1; then exit 1; fi
test "$(cli get "$(printf 'online' | cli create)")" = online
echo "Restart and persistent volume checks passed."
