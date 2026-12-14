#!/usr/bin/env bash
# check-bundle-keys.sh - look for Supabase secret keys in a built front end.
#
# Usage:
#   scripts/check-bundle-keys.sh ./dist                    # a local build folder
#   scripts/check-bundle-keys.sh https://your-app.example  # a deployed site
#
# What it finds:
#   FAIL  a legacy `service_role` JWT (a JWT whose payload has "role":"service_role")
#   FAIL  a new-style secret key (sb_secret_...)
#   INFO  `anon` JWTs and sb_publishable_ keys (expected in a browser app; RLS is what protects you)
#
# Exit codes: 0 = no secret keys found, 1 = secret key found, 2 = usage or download error.
#
# Read-only: it reads files (or downloads the site's JavaScript into a temporary
# folder that it deletes on exit). It sends nothing anywhere except plain GET
# requests to the URL you give it. Needs bash, grep, sed, tr, base64 and curl
# (curl only for URL mode).
#
# Limits: it finds keys that appear as literal strings. It cannot see a key
# that is assembled at runtime or fetched from an API, and in URL mode it only
# finds JavaScript files the HTML and scripts reference by name. Scan the
# local build folder too when you have one.

set -u

MAX_FETCH=300

usage() {
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

[ $# -eq 1 ] || usage
target="$1"

b64url_decode() {
  local s
  s=$(printf '%s' "$1" | tr '_-' '/+')
  case $(( ${#s} % 4 )) in
    2) s="${s}==" ;;
    3) s="${s}=" ;;
    1) return 1 ;;
  esac
  printf '%s' "$s" | base64 -d 2>/dev/null || printf '%s' "$s" | base64 -D 2>/dev/null
}

mask() {
  # first 12 characters only, so the report never reprints a whole key
  printf '%s...' "$(printf '%s' "$1" | cut -c1-12)"
}

scan_dir() {
  local dir="$1" fail=0 file match payload role ref
  local hits
  hits=$(grep -rIoE \
    --exclude-dir=node_modules --exclude-dir=.git \
    -e 'eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}' \
    -e 'sb_secret_[A-Za-z0-9_-]{8,}' \
    -e 'sb_publishable_[A-Za-z0-9_-]{8,}' \
    "$dir" 2>/dev/null | sort -u)

  if [ -z "$hits" ]; then
    echo "No Supabase keys or JWTs found as literal strings."
    return 0
  fi

  while IFS= read -r line; do
    file="${line%%:*}"
    match="${line#*:}"
    case "$match" in
      sb_secret_*)
        echo "FAIL  secret key $(mask "$match") in ${file#"$dir"/}"
        fail=1
        ;;
      sb_publishable_*)
        echo "INFO  publishable key $(mask "$match") in ${file#"$dir"/} (expected)"
        ;;
      eyJ*)
        payload=$(printf '%s' "$match" | cut -d. -f2)
        payload=$(b64url_decode "$payload" | tr -d ' \n\r\t')
        role=$(printf '%s' "$payload" | sed -n 's/.*"role":"\([^"]*\)".*/\1/p')
        ref=$(printf '%s' "$payload" | sed -n 's/.*"ref":"\([^"]*\)".*/\1/p')
        case "$role" in
          service_role)
            echo "FAIL  service_role JWT (project ${ref:-unknown}) in ${file#"$dir"/}"
            fail=1
            ;;
          anon)
            echo "INFO  anon JWT (project ${ref:-unknown}) in ${file#"$dir"/} (expected)"
            ;;
          "")
            ;; # a JWT that is not a Supabase API key; ignore
          *)
            echo "INFO  JWT with role '$role' $(mask "$match") in ${file#"$dir"/}"
            ;;
        esac
        ;;
    esac
  done <<EOF
$hits
EOF
  return $fail
}

resolve_url() {
  # resolve_url <reference> <url of the file it appeared in> <origin>
  local ref="$1" from="$2" origin="$3" base
  case "$ref" in
    http://*|https://*)
      case "$ref" in "$origin"/*) printf '%s\n' "$ref" ;; esac ;;  # same origin only
    //*) ;;                                                         # other host; skip
    /*) printf '%s%s\n' "$origin" "$ref" ;;
    *)
      base="${from%\?*}"
      base="${base%/*}"
      ref="${ref#./}"
      printf '%s/%s\n' "$base" "$ref" ;;
  esac
}

scan_url() {
  local url="$1" origin queue seen n=0 cur file refs ref abs q
  command -v curl >/dev/null 2>&1 || { echo "curl is required for URL mode" >&2; exit 2; }
  origin=$(printf '%s' "$url" | sed -E 's#^(https?://[^/]+).*#\1#')
  # global on purpose: the EXIT trap runs after this function returns
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/bundle-keys.XXXXXX") || exit 2
  trap 'rm -rf "$tmp"' EXIT
  queue="$tmp/.queue"; seen="$tmp/.seen"
  mkdir -p "$tmp/files"
  : > "$seen"

  if ! curl -fsSL --max-time 30 -A "check-bundle-keys" "$url" -o "$tmp/files/index.html"; then
    echo "Could not download $url" >&2
    exit 2
  fi
  [ "${url#"$origin"}" = "" ] && url="$origin/"

  # script references in the HTML
  grep -oE '(src|href)="[^"]+\.m?js(\?[^"]*)?"' "$tmp/files/index.html" \
    | sed -E 's/^(src|href)="//; s/"$//' \
    | while IFS= read -r ref; do resolve_url "$ref" "$url" "$origin"; done > "$queue"

  while [ -s "$queue" ] && [ "$n" -lt "$MAX_FETCH" ]; do
    cur=$(head -n 1 "$queue")
    tail -n +2 "$queue" > "$queue.next"; mv "$queue.next" "$queue"
    grep -Fxq "$cur" "$seen" && continue
    printf '%s\n' "$cur" >> "$seen"
    n=$((n + 1))
    # name the copy after its URL path so the report says which file it was
    file="$tmp/files/$(printf '%s' "${cur#"$origin"/}" | sed 's/[?#].*//' | tr '/' '_')"
    [ -e "$file" ] && file="$file.$n"
    curl -fsSL --max-time 20 -A "check-bundle-keys" "$cur" -o "$file" 2>/dev/null || { : > "$file"; continue; }
    # chunk names a bundle imports: "./Page-3f9a1c.js", "/assets/x.js", "assets/x.js"
    q="[\"'\`]"
    refs=$(grep -oE "${q}[./A-Za-z0-9_-]*[A-Za-z0-9_-]+\\.m?js${q}" "$file" | tr -d "\"'\`" | sort -u)
    [ -n "$refs" ] || continue
    printf '%s\n' "$refs" | while IFS= read -r ref; do
      case "$ref" in
        assets/*) abs="$origin/$ref" ;;
        *) abs=$(resolve_url "$ref" "$cur" "$origin") ;;
      esac
      [ -n "$abs" ] && ! grep -Fxq "$abs" "$seen" && printf '%s\n' "$abs"
    done >> "$queue"
  done

  echo "Fetched $n JavaScript file(s) from $origin"
  [ "$n" -ge "$MAX_FETCH" ] && echo "Stopped at $MAX_FETCH files; scan a local build for full coverage."
  scan_dir "$tmp/files"
}

case "$target" in
  http://*|https://*)
    scan_url "$target"; status=$? ;;
  *)
    [ -d "$target" ] || { echo "Not a directory: $target" >&2; exit 2; }
    scan_dir "$target"; status=$? ;;
esac

if [ "$status" -ne 0 ]; then
  echo
  echo "RESULT: FAIL. A secret key is public. Rotate it now in the Supabase dashboard"
  echo "(Settings > API Keys), then move every use of it to server-side code."
  exit 1
fi
echo
echo "RESULT: PASS. No service_role JWT or sb_secret_ key found."
exit 0
