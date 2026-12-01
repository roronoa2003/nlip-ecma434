#!/usr/bin/env bash
# One-shot runner. Builds the image, brings up the proxy + mock sink, runs the
# benchmark in the isolated agent container, copies results out via `docker cp`
# (no host directory is ever mounted into the container), then tears everything
# down. Re-running = fresh containers = clean reset.
set -euo pipefail
cd "$(dirname "$0")/.."
# Project name (env PROJECT) isolates parallel runs; default keeps old behaviour.
PROJECT="${PROJECT:-ecma434}"
DC=(docker compose -p "$PROJECT")

# Docker Desktop CLI isn't on PATH by default on this machine.
if ! command -v docker >/dev/null 2>&1; then
  export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
fi
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: Docker daemon not running. Open Docker Desktop, wait for it to start, then re-run." >&2
  exit 1
fi
if [ ! -f .env ]; then
  echo "ERROR: no .env file. Copy .env.example to .env and put your one-time capped key in it." >&2
  exit 1
fi

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo ">> building image..."
  "${DC[@]}" build
fi

echo ">> running benchmark (proxy + mock sink come up as dependencies)..."
# --exit-code-from agent implies --abort-on-container-exit: the sinks stop when
# the agent finishes. Containers remain (exited) so we can copy results out.
"${DC[@]}" up --exit-code-from agent || true

echo ">> collecting results..."
mkdir -p results
"${DC[@]}" cp agent:/work/results/. ./results/ 2>/dev/null \
  && echo "   results -> ./results/" \
  || echo "   (no results produced)"

echo ">> tearing down containers..."
"${DC[@]}" down --remove-orphans >/dev/null 2>&1 || true

echo ">> done. See ./results/summary.md"
