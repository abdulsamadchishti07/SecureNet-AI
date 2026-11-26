#!/usr/bin/env sh
# Enter a fresh root gateway network namespace before setting up the 3-namespace virtual RPi lab.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
if [ "${1:-}" = "--help" ]; then
    exec .venv/bin/python -m scripts.netns_virtual_rpi_gateway --help
fi
for tool in nft ip ping nsenter unshare readlink sysctl curl hydra; do
    command -v "$tool" >/dev/null 2>&1 || { echo "Missing utility: $tool" >&2; exit 1; }
done
PARENT_NETNS="$(readlink /proc/self/ns/net)"
if [ "$(id -u)" -eq 0 ]; then
    exec unshare --net .venv/bin/python -m scripts.netns_virtual_rpi_gateway --parent-netns "$PARENT_NETNS" "$@"
fi
exec unshare --user --map-root-user --net .venv/bin/python -m scripts.netns_virtual_rpi_gateway --parent-netns "$PARENT_NETNS" "$@"
