#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: ./run-phase2.sh --checkout DIR [options]

Runs ctpr check, ctpr compat and ctpr decide on the output of run-phase1.sh.

  --checkout DIR           Local checkout that run-phase1.sh scanned, already built
  --cves FILE              Phase 1 CVEs (default: cves.json)
  --functions FILE         Phase 1 extraction results (default: functions.json)
  --reachability-out FILE  ctpr check results (default: reachability.json)
  --compat-out FILE        ctpr compat results (default: compat.json)
  --decisions-out FILE     One action per group (default: decisions.json)
  --deferred-out FILE      Deferred CVEs (default: deferred-cves.json)
  --verify-code            Also compare the installed functions with the fix and the published release
  --dynamic                Also run the app's tests, and count the functions they execute as reachable
  --entry PATH             Jelly entry file or directory inside checkout (default: dist)
  -h, --help               Show this help

Output paths are relative to the current directory. Existing files are replaced.
Needs uv, Node.js 22 or later and npm. Run run-phase1.sh first to install missing tools.
HELP
}

checkout=
cves=cves.json
functions=functions.json
reachability_out=reachability.json
compat_out=compat.json
decisions_out=decisions.json
deferred_out=deferred-cves.json
entry=dist
verify=()
dynamic=()
while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --verify-code) verify=(--verify-code); shift ;;
    --dynamic) dynamic=(--dynamic); shift ;;
    --checkout|--cves|--functions|--reachability-out|--compat-out|--decisions-out|--deferred-out|--entry)
      if (($# < 2)) || [[ -z "$2" || "$2" == --* ]]; then
        printf 'Missing value for %s\n' "$1" >&2
        exit 2
      fi
      case "$1" in
        --checkout) checkout=$2 ;;
        --cves) cves=$2 ;;
        --functions) functions=$2 ;;
        --reachability-out) reachability_out=$2 ;;
        --compat-out) compat_out=$2 ;;
        --decisions-out) decisions_out=$2 ;;
        --deferred-out) deferred_out=$2 ;;
        --entry) entry=$2 ;;
      esac
      shift 2 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$checkout" || ! -d "$checkout" ]]; then
  printf 'Pass an existing directory with --checkout.\n' >&2
  exit 2
fi
for input in "$cves" "$functions"; do
  if [[ ! -f "$input" ]]; then
    printf 'Missing Phase 1 file: %s. Run run-phase1.sh first.\n' "$input" >&2
    exit 2
  fi
done
outputs=("$reachability_out" "$compat_out" "$decisions_out" "$deferred_out")
for output in "${outputs[@]}"; do
  if [[ ! -d "$(dirname -- "$output")" || -d "$output" ]]; then
    printf 'Expected a file path with an existing parent: %s\n' "$output" >&2
    exit 2
  fi
done
if [[ $(printf '%s\n' "${outputs[@]}" "$cves" "$functions" | xargs -d '\n' realpath -m -- | sort | uniq -d) ]]; then
  printf 'Choose distinct paths for the input and output files.\n' >&2
  exit 2
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
# Same tool folder as run-phase1.sh, so the tools it installed are found.
tools_dir=${XDG_CACHE_HOME:-"$HOME/.cache"}/ctpr
export PATH="$tools_dir/bin:$tools_dir/node/bin:$HOME/.local/bin:$PATH"
if ! uv --version >&2 ||
   ! node -e 'process.exit(process.versions.node.split(".")[0] < 22 ? 1 : 0)' 2>/dev/null ||
   ! npm --version >/dev/null 2>&1; then
  printf 'Needs uv, Node.js 22 or later and npm. Run run-phase1.sh to install them.\n' >&2
  exit 2
fi
node --version >&2
jelly="$repo_dir/node_modules/.bin/jelly"
if ! "$jelly" --version >/dev/null 2>&1; then
  npm ci --include=dev --prefix "$repo_dir"
fi
"$jelly" --version >&2
if [[ -f "$checkout/package-lock.json" && ! -d "$checkout/node_modules" ]]; then
  npm ci --ignore-scripts --prefix "$checkout"
fi
run=(uv run --locked --project "$repo_dir/vf-extract")

# Each step writes to the stage first, so a failed step leaves earlier results untouched.
"${run[@]}" ctpr check "$checkout" --functions "$functions" --entry "$entry" "${verify[@]}" "${dynamic[@]}" > "$stage/reachability.json"
cp -- "$stage/reachability.json" "$reachability_out"
printf 'Reachability results: %s\n' "$reachability_out"

"${run[@]}" ctpr compat "$checkout" --cves "$cves" --entry "$entry" > "$stage/compat.json"
cp -- "$stage/compat.json" "$compat_out"
printf 'Upgrade results: %s\n' "$compat_out"

"${run[@]}" ctpr decide --reachability "$reachability_out" --compat "$compat_out" \
  --deferred-out "$stage/deferred.json" > "$stage/decisions.json"
cp -- "$stage/decisions.json" "$decisions_out"
cp -- "$stage/deferred.json" "$deferred_out"
printf 'Decisions: %s\nDeferred CVEs: %s\n' "$decisions_out" "$deferred_out"
