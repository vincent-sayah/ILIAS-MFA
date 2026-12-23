#!/usr/bin/env bash
# Compatibility entry point for first installation of the current dev pilot.
set -euo pipefail
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
exec bash "$repo/tools/deploy-dev-plugin.sh" "$@"
