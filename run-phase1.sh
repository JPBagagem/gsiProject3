#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: ./run-phase1.sh --checkout DIR [options]

  --checkout DIR        Local checkout to scan
  --cves-out FILE       Normalized vulnerabilities (default: cves.json)
  --functions-out FILE  Function extraction results (default: functions.json)
  --llm-command CMD     Model CLI or wrapper that reads the prompt on stdin
  --model NAME          Pass -m NAME to the model CLI (defaults to llm if unset)
  -h, --help            Show this help

Output paths are relative to the current directory. Existing files are replaced.
HELP
}

checkout=
cves_out=cves.json
functions_out=functions.json
while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --checkout|--cves-out|--functions-out|--llm-command|--model)
      if (($# < 2)) || [[ -z "$2" || "$2" == --* ]]; then
        printf 'Missing value for %s\n' "$1" >&2
        exit 2
      fi
      case "$1" in
        --checkout) checkout=$2 ;;
        --cves-out) cves_out=$2 ;;
        --functions-out) functions_out=$2 ;;
        --llm-command) export VF_EXTRACT_LLM_COMMAND="$2" ;;
        --model) export VF_EXTRACT_LLM_MODEL="$2" ;;
      esac
      shift 2 ;;
    *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$checkout" || ! -d "$checkout" ]]; then
  printf 'Pass an existing directory with --checkout.\n' >&2
  exit 2
fi
if [[ "$(realpath -m -- "$cves_out")" == "$(realpath -m -- "$functions_out")" ||
      "$cves_out" -ef "$functions_out" ]]; then
  printf 'Choose distinct paths for the two output files.\n' >&2
  exit 2
fi

for output in "$cves_out" "$functions_out"; do
  if [[ ! -d "$(dirname -- "$output")" || -d "$output" ]]; then
    printf 'Expected a file path with an existing parent: %s\n' "$output" >&2
    exit 2
  fi
done

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
run=(uv run --locked --project "$repo_dir/vf-extract")

"${run[@]}" ctpr-scan "$checkout" > "$stage/cves.json"
jq -c '.[]' "$stage/cves.json" > "$stage/queue.jsonl"
cp -- "$stage/cves.json" "$cves_out"

failed=0
: > "$stage/results.jsonl"
while IFS= read -r cve; do
  if "${run[@]}" vf-extract - <<< "$cve" > "$stage/result.json"; then
    cat -- "$stage/result.json" >> "$stage/results.jsonl"
  else
    status=$?
    jq -c --argjson status "$status" \
      '{id, package, installedVersion, error: "Extraction failed", exitCode: $status}' \
      <<< "$cve" >> "$stage/results.jsonl"
    failed=1
  fi
done < "$stage/queue.jsonl"

jq -s '.' "$stage/results.jsonl" > "$functions_out"
printf 'CVEs: %s\nExtraction results: %s\n' "$cves_out" "$functions_out"
exit "$failed"
