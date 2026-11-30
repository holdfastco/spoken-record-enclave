#!/bin/bash
# Fetches the files weights.lock lists from Hugging Face, each repository at the commit build.env pins, with no token,
# into weights/<owner>--<name>/, and checks every file against the lock; a file that differs, or one the lock does not
# list, fails the fetch. The Dockerfile checks them again.
#   ./fetch-weights.sh [folder]        default: weights
set -euo pipefail
cd "$(dirname "$0")"
. ./build.env
out="${1:-weights}"
lock="$PWD/weights.lock"
mkdir -p "$out"
commit_of() {
  case "$1" in
    "${PARAKEET_REPOSITORY/\//--}") echo "$PARAKEET_REPOSITORY $PARAKEET_COMMIT" ;;
    "${NEMOTRON_REPOSITORY/\//--}") echo "$NEMOTRON_REPOSITORY $NEMOTRON_COMMIT" ;;
    *) echo "weights.lock names a repository build.env does not pin: $1" >&2; return 1 ;;
  esac
}
grep -v '^#' weights.lock | while read -r sum path; do
  folder="${path%%/*}"
  file="${path#*/}"
  read -r repository commit <<< "$(commit_of "$folder")"
  mkdir -p "$out/$(dirname "$path")"
  if [ -f "$out/$path" ] && echo "$sum  $out/$path" | sha256sum --check --strict --quiet 2> /dev/null; then
    continue
  fi
  echo "fetching $path"
  curl -fsSL --retry 4 --retry-delay 10 -o "$out/$path" "https://huggingface.co/$repository/resolve/$commit/$file"
done
(cd "$out" && grep -v '^#' "$lock" | sha256sum --check --strict --quiet)
test "$(find "$out" -type f | wc -l | tr -d ' ')" = "$(grep -vc '^#' weights.lock)"
echo "the $(grep -vc '^#' weights.lock) files of weights.lock are in $out and match it"
