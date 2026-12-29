#!/usr/bin/env bash
# Optional Java-like decompilation (requires locally installed JADX).
# Only run on APKs you have rights to analyze; keep private output private.
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo "Usage: $0 /path/to/app.apk /private/output_dir" >&2
  exit 2
fi
command -v jadx >/dev/null || { echo "Install JADX first: https://github.com/skylot/jadx" >&2; exit 1; }
input="$1"
output="$2"
if [ ! -f "$input" ]; then echo "Missing file: $input" >&2; exit 1; fi
mkdir -p "$output"
jadx --show-bad-code --deobf -j 4 -d "$output" "$input"
echo "Java-like decompilation complete. Review JADX warnings and do not assume 100% success."
