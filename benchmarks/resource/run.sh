#!/usr/bin/env bash
# Local-only, budget-free resource qualification. Never targets third-party hosts.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROFILE="${1:-small}"
RATE="${BENCH_RATE:-200}"
DURATION="${BENCH_SECONDS:-30}"
WORKERS="${BENCH_WORKERS:-20}"
ORDER="${BENCH_ORDER:-go-rust}"

die() { echo "ERROR: $*" >&2; exit 2; }
is_number() { [[ "$1" =~ ^[0-9]+$ ]]; }

case "$ORDER" in
  go-rust|rust-go) ;;
  *) die "BENCH_ORDER must be go-rust or rust-go" ;;
esac

case "$PROFILE" in
  low)    CPUS="0.5"; MEM_MIB=256 ;;
  small)  CPUS="1"; MEM_MIB=512 ;;
  medium) CPUS="2"; MEM_MIB=1024 ;;
  *) die "supported profiles: low | small | medium; 4GiB requires Agent37 or a safely resized VM" ;;
esac

for number in "$RATE" "$DURATION" "$WORKERS"; do
  is_number "$number" || die "rate, seconds and workers must be positive integers"
done
(( RATE >= 1 && RATE <= 2000 )) || die "rate must be 1-2000 for isolated loopback tests"
(( DURATION >= 1 && DURATION <= 120 )) || die "duration must be 1-120 seconds"
(( WORKERS >= 1 && WORKERS <= 100 )) || die "workers must be 1-100"
(( RATE * DURATION <= 24000 )) || die "up to 24000 scheduled operations per run"

command -v docker >/dev/null || die "Docker is required"
docker info >/dev/null 2>&1 || die "Docker daemon is not running; start Docker Desktop manually"
command -v go >/dev/null || die "Go toolchain is required"
command -v python3 >/dev/null || die "Python 3 is required to combine result files"

ARCH_RAW="$(docker info --format '{{.Architecture}}')"
case "$ARCH_RAW" in
  arm64|aarch64) ARCH="arm64" ;;
  amd64|x86_64) ARCH="amd64" ;;
  *) die "unsupported Docker architecture $ARCH_RAW" ;;
esac

VM_BYTES="$(docker info --format '{{.MemTotal}}')"
REQUIRED_BYTES="$(( (MEM_MIB + 1024) * 1024 * 1024 ))"
(( VM_BYTES > REQUIRED_BYTES )) || die "Docker VM RAM insufficient; need gateway cap plus >=1GiB for generator/overhead"

RUN_DIR="${RESOURCE_REPORT_DIR:-$ROOT/benchmarks/reports/raw/$(date -u +%Y%m%dT%H%M%SZ)-$PROFILE}"
mkdir -p "$RUN_DIR"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/devicebridge-resource.XXXXXX")"
NAME=""
SAMPLER_PID=""
cleanup() {
  if [[ -n "$SAMPLER_PID" ]]; then
    kill "$SAMPLER_PID" >/dev/null 2>&1 || true
    wait "$SAMPLER_PID" 2>/dev/null || true
  fi
  if [[ -n "$NAME" ]]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$BUILD_DIR"
}
trap cleanup EXIT

cd "$ROOT"
echo "run_dir=$RUN_DIR"
echo "profile=$PROFILE cpus=$CPUS hard_memory=${MEM_MIB}MiB architecture=$ARCH rate=$RATE duration=$DURATION"
{
  printf 'git_sha=%s\n' "$(git rev-parse HEAD)"
  printf 'go_version=%s\n' "$(go version)"
  printf 'docker_arch=%s\n' "$ARCH"
  printf 'docker_mem_bytes=%s\n' "$VM_BYTES"
  printf 'profile=%s\n' "$PROFILE"
  printf 'execution_order=%s\n' "$ORDER"
  printf 'cpu_cap=%s\n' "$CPUS"
  printf 'memory_cap_mib=%s\n' "$MEM_MIB"
  printf 'rate=%s\nseconds=%s\nworkers=%s\n' "$RATE" "$DURATION" "$WORKERS"
  printf 'tooling=cgroup v2 hard caps; no external networking\n'
} > "$RUN_DIR/metadata.txt"

mkdir -p "$BUILD_DIR/go"
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags '-s -w' \
  -o "$BUILD_DIR/go/gateway" ./cmd/gateway-go
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags '-s -w' \
  -o "$BUILD_DIR/go/bench" ./cmd/bench-sustained

printf 'FROM scratch\nCOPY gateway /gateway\nENTRYPOINT ["/gateway"]\n' > "$BUILD_DIR/go/Dockerfile"
docker build --quiet --platform "linux/$ARCH" -t devicebridge-bench-go:local \
  "$BUILD_DIR/go" >/dev/null
printf 'FROM scratch\nCOPY bench /bench\nENTRYPOINT ["/bench"]\n' > "$BUILD_DIR/go/Dockerfile.bench"
docker build --quiet --platform "linux/$ARCH" -f "$BUILD_DIR/go/Dockerfile.bench" \
  -t devicebridge-bench-driver:local "$BUILD_DIR/go" >/dev/null

docker build --quiet --platform "linux/$ARCH" \
  -f "$ROOT/benchmarks/resource/Dockerfile.rust" -t devicebridge-bench-rust:local "$ROOT" >/dev/null

run_one() {
  local lang="$1" image port
  if [[ "$lang" == go ]]; then image="devicebridge-bench-go:local"; port=8080
  else image="devicebridge-bench-rust:local"; port=8081; fi
  NAME="dbbench-$PROFILE-$$-$lang"

  docker run -d --name "$NAME" --network none --cpus "$CPUS" \
    --memory "${MEM_MIB}m" --memory-swap "${MEM_MIB}m" \
    --pids-limit=128 --read-only --cap-drop=ALL --security-opt no-new-privileges \
    -e "DEVICEBRIDGE_LISTEN=127.0.0.1:$port" \
    -e "GOMEMLIMIT=$((MEM_MIB * 75 / 100))MiB" "$image" >/dev/null
  docker inspect -f 'memory={{.HostConfig.Memory}} nanocpus={{.HostConfig.NanoCpus}} memoryswap={{.HostConfig.MemorySwap}}' "$NAME" \
    > "$RUN_DIR/$lang-limits.txt"
  docker image inspect -f 'id={{.Id}} arch={{.Architecture}}' "$image" >> "$RUN_DIR/$lang-limits.txt"

  local stop_file="$RUN_DIR/$lang-stop"
  (
    while [[ ! -e "$stop_file" ]]; do
      docker stats --no-stream --format '{{.MemUsage}} | {{.CPUPerc}}' "$NAME" \
        >> "$RUN_DIR/$lang-sampled-stats.txt" 2>/dev/null || true
      sleep 1
    done
  ) &
  SAMPLER_PID="$!"

  local result=0
  echo "Starting constrained $lang: cpus=$CPUS memory=${MEM_MIB}MiB"
  docker run --rm --network "container:$NAME" --cpus=2 --memory=512m \
    --memory-swap=512m --pids-limit=128 --read-only --cap-drop=ALL \
    --security-opt no-new-privileges devicebridge-bench-driver:local \
    -url "http://127.0.0.1:$port/mcp" -rate "$RATE" -seconds "$DURATION" \
    -workers "$WORKERS" > "$RUN_DIR/$lang-result.json" 2> "$RUN_DIR/$lang-driver.err" || result="$?"

  touch "$stop_file"
  wait "$SAMPLER_PID" || true
  SAMPLER_PID=""
  docker inspect -f 'status={{.State.Status}} oom_killed={{.State.OOMKilled}} exit_code={{.State.ExitCode}}' \
    "$NAME" > "$RUN_DIR/$lang-state.txt"
  docker logs "$NAME" > "$RUN_DIR/$lang-gateway.log" 2>&1 || true
  cat "$RUN_DIR/$lang-result.json" || true
  docker rm -f "$NAME" >/dev/null
  NAME=""
  (( result == 0 )) || die "benchmark generator failed for $lang; logs retained at $RUN_DIR"
}

if [[ "$ORDER" == "go-rust" ]]; then
  run_one go
  run_one rust
else
  run_one rust
  run_one go
fi

python3 - "$RUN_DIR" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
out = {
    "note": "Synthetic tools/list, 30-second-style limited load; NOT a production capacity or Agent37 result",
    "languages": {}
}
for language in ("go", "rust"):
    data = json.loads((p / f"{language}-result.json").read_text())
    state = (p / f"{language}-state.txt").read_text().strip()
    out["languages"][language] = {"result": data, "state": state}
    if "oom_killed=true" in state or "status=running" not in state:
        raise RuntimeError(f"{language}: unexpected container exit/OOM: {state}")
(p / "summary.json").write_text(json.dumps(out, indent=2)+"\n")
print(json.dumps(out, indent=2))
PY
echo "RESULTS_COMPLETE=$RUN_DIR"
