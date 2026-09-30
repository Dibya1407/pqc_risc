#!/usr/bin/env bash
# Root setup wrapper — delegates to scripts/setup.sh
exec "$(dirname "$0")/scripts/setup.sh" "$@"
