#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd -- "$(dirname -- "$0")/../../.." && pwd)"
output_dir="${1:-$project_root/out-netgram/bin}"
mkdir -p -- "$output_dir"
winegcc -m64 -o "$output_dir/netgram-ngdata-unprotect" \
	"$project_root/Telegram/SourceFiles/netgram/ngdata_unprotect.c" -lcrypt32
test -s "$output_dir/netgram-ngdata-unprotect.exe.so"
