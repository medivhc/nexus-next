#!/usr/bin/env bash
# R276 experimental one-click operations intentionally disabled pending review.
set -euo pipefail
if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
    printf '%s\n' 'Nexus experimental selfhost (R276)' \
        'Start and stop are temporarily unavailable; no files, processes or containers are changed.' \
        'See docs/discovery-self-hosted.md for the existing manually managed server interface.'
    exit 0
fi
printf '%s\n' 'R276 experimental selfhost start/stop is disabled pending ownership, rollback and network validation. No changes made.' >&2
exit 1
