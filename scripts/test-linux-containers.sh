#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
test_dir="$(mktemp -d)"
network_name="chaukas-m2-check-$$"
hub_pid=""
container_names=()

cleanup() {
  if [[ -n "$hub_pid" ]]; then
    kill "$hub_pid" 2>/dev/null || true
    wait "$hub_pid" 2>/dev/null || true
  fi
  for container_name in "${container_names[@]}"; do
    docker rm -f "$container_name" >/dev/null 2>&1 || true
  done
  docker network rm "$network_name" >/dev/null 2>&1 || true
  rm -rf -- "$test_dir"
}
trap cleanup EXIT INT TERM

go build -trimpath -ldflags='-buildid=' -o "$test_dir/chaukas-agent" ./cmd/chaukas-agent
go build -trimpath -ldflags='-buildid=' -o "$test_dir/fakehub" ./internal/audit/testdata/fakehub.go
chmod 0755 "$test_dir/chaukas-agent" "$test_dir/fakehub"

images=("ubuntu:24.04" "debian:bookworm-slim" "fedora:latest" "ubuntu:24.04")
users=("1000:1000" "1000:1000" "1000:1000" "0:0")
for image in "${images[@]}"; do
  docker pull "$image"
  printf 'Container test image: %s\n' "$(docker image inspect --format='{{index .RepoDigests 0}}' "$image")"
done

docker network create --internal "$network_name" >/dev/null
hub_ip="$(docker network inspect --format='{{(index .IPAM.Config 0).Gateway}}' "$network_name")"
if [[ -z "$hub_ip" ]]; then
  printf 'Docker did not assign an isolated bridge gateway.\n' >&2
  exit 1
fi

invite_file="$test_dir/invites"
summary_file="$test_dir/results.json"
hub_log="$test_dir/fakehub.log"
"$test_dir/fakehub" "$hub_ip" "$invite_file" "$summary_file" 4 90 >"$hub_log" 2>&1 &
hub_pid=$!
for attempt in {1..100}; do
  if [[ -s "$invite_file" ]]; then break; fi
  if ! kill -0 "$hub_pid" 2>/dev/null; then cat "$hub_log" >&2; exit 1; fi
  sleep 0.1
done
if [[ ! -s "$invite_file" ]]; then
  printf 'Fake hub did not create its private test invites.\n' >&2
  exit 1
fi
mapfile -t invites < "$invite_file"
if [[ "${#invites[@]}" -ne 4 ]]; then
  printf 'Fake hub created the wrong number of private invites.\n' >&2
  exit 1
fi

run_agent_with_pty() {
  local container_name="$1"
  local invite_code="$2"
  python3 - "$container_name" "$invite_code" <<'PY'
import os, pty, select, signal, struct, subprocess, sys, termios, time

container, invite = sys.argv[1], sys.argv[2].encode()
pid, fd = pty.fork()
if pid == 0:
    os.execvp("docker", ["docker", "exec", "--interactive", "--tty", container, "/chaukas-agent"])
fcntl = __import__("fcntl")
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
captured = bytearray()
sent_invite = False
sent_consent = False
deadline = time.monotonic() + 45
status = None
while time.monotonic() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.2)
    if ready:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            done, value = os.waitpid(pid, os.WNOHANG)
            if done:
                status = value
                break
            continue
        captured.extend(chunk)
        if not sent_invite and b"Paste the invite code (hidden input):" in captured:
            os.write(fd, invite + b"\n")
            sent_invite = True
        if sent_invite and not sent_consent and b"Type yes:" in captured:
            os.write(fd, b"yes\n")
            sent_consent = True
    done, value = os.waitpid(pid, os.WNOHANG)
    if done:
        status = value
        break
if status is None:
    os.kill(pid, signal.SIGTERM)
    _, status = os.waitpid(pid, 0)
    captured.extend(b"\ncontainer agent interaction timed out\n")
text = bytes(captured).replace(invite, b"[REDACTED]").decode("utf-8", "replace")
print(text, end="")
if not sent_invite or not sent_consent or not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
    sys.exit(1)
PY
}

socket_snapshot() {
  docker exec -i "$1" /bin/sh <<'SH'
for table in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
  if [ -r "$table" ]; then
    awk -v table="$table" 'NR > 1 && (table ~ /udp/ || $4 == "0A") { print table, $0 }' "$table"
  fi
done
SH
}

for index in "${!images[@]}"; do
  image="${images[$index]}"
  container_name="chaukas-m2-$PPID-$index"
  container_names+=("$container_name")
  user="${users[$index]}"
  printf '\nRunning one-run agent in %s as UID %s...\n' "$image" "${user%%:*}"
  docker create --name "$container_name" --network "$network_name" --user "$user" "$image" /bin/sh -c 'while :; do sleep 1; done' >/dev/null
  docker cp "$test_dir/chaukas-agent" "$container_name:/chaukas-agent" >/dev/null
  docker start "$container_name" >/dev/null
  before_diff="$(docker diff "$container_name")"
  before_listeners="$(socket_snapshot "$container_name")"
  run_agent_with_pty "$container_name" "${invites[$index]}"
  state="$(docker inspect --format='{{.State.Status}}' "$container_name")"
  after_diff="$(docker diff "$container_name")"
  if [[ "$state" != "running" ]]; then
    printf 'Unexpected container state after agent: %s\n' "$state" >&2
    exit 1
  fi
  if docker top "$container_name" | grep -q 'chaukas-agent'; then
    printf 'Agent process remained in the client container.\n' >&2
    exit 1
  fi
  after_listeners="$(socket_snapshot "$container_name")"
  if [[ "$before_listeners" != "$after_listeners" ]]; then
    printf 'Agent changed the client TCP or UDP listener set.\n' >&2
    printf 'Before:\n%s\nAfter:\n%s\n' "$before_listeners" "$after_listeners" >&2
    exit 1
  fi
  if [[ "$before_diff" != "$after_diff" ]]; then
    printf 'Agent changed the container filesystem beyond the supplied executable.\n' >&2
    diff -u <(printf '%s\n' "$before_diff") <(printf '%s\n' "$after_diff") || true
    exit 1
  fi
  printf 'Agent process exited; container state=%s; no new client TCP/UDP listener; no additional filesystem changes.\n' "$state"
  docker rm -f "$container_name" >/dev/null
done

wait "$hub_pid"
hub_pid=""
printf '\n%s\n' "$(cat "$hub_log")"
printf '%s\n' "$(cat "$summary_file")"
printf 'Isolated Docker network was used; no published ports were created.\n'
