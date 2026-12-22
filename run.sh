#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'HELP'
Usage: ./run.sh --checkout DIR [options]

Scans the checkout, extracts the vulnerable functions, checks their reachability,
tries one upgrade per package, and chooses an action for each package.

  --checkout DIR           Local checkout to scan, already built
  --cves-out FILE          Normalized vulnerabilities (default: cves.json)
  --functions-out FILE     Function extraction results (default: functions.json)
  --reachability-out FILE  ctpr check results (default: reachability.json)
  --compat-out FILE        ctpr compat results (default: compat.json)
  --decisions-out FILE     One action per package and installed version (default: decisions.json)
  --deferred-out FILE      Deferred CVEs (default: deferred-cves.json)
  --exploit-out FILE       ctpr exploit results, which set the PR priority (default: exploitability.json)
  --rules-out DIR          Folder for the Semgrep rules of the CVEs to mitigate (default: rules)
  --rules-result-out FILE  ctpr rule results, an empty array when no CVE is to be mitigated (default: rules.json)
  --apply-upgrades         Also install the compatible upgrades in the checkout, then validate them
  --upgrades-out FILE      ctpr upgrade results, with --apply-upgrades (default: upgrades.json)
  --migrations-out FILE    ctpr migrate results, with --apply-upgrades (default: migrations.json)
  --mitigations-out FILE   ctpr mitigate results, with --apply-upgrades (default: mitigations.json)
  --validation-out DIR     ctpr validate results and logs, with --apply-upgrades (default: validation)
  --publish                With --apply-upgrades: commit, push and open a PR if validation passed,
                           and open manual-review Issues. The checkout must be a git repository root
  --publish-out FILE       ctpr publish results, with --publish (default: published.json)
  --max-open-prs N         With --publish, open no PR while N ctpr PRs are open
                           (default: maxOpenPrs in the checkout's ctpr.json, else 5)
  --verify-code            Also compare the installed functions with the fix and the published release
  --dynamic                Also run the app's tests, and count the functions they execute as reachable
  --entry PATH             Jelly entry file or directory inside checkout (default: dist)
  --exclude-packages NAMES Comma-separated packages that Jelly does not analyze, when it runs out of memory.
                           A CVE with no path found is then inconclusive
  --build CMD              Shell command that builds the app (default: its npm build script)
  --test CMD               Shell command that runs the app's tests (default: its npm test script)
  --agent-command CMD      Agent CLI that reads the prompt on stdin and edits the checkout, for Agent B
                           (needed with --apply-upgrades when a decision is migrate or mitigate)
  --llm-command CMD        Model CLI or wrapper that reads the prompt on stdin
  --model NAME             Pass -m NAME to the model CLI (defaults to llm if unset)
  -h, --help               Show this help

Output paths are relative to the current directory. Existing files are replaced.
Missing tools are installed locally on Linux when needed.
--apply-upgrades changes package.json, package-lock.json and node_modules in the checkout.
HELP
}

download() {
  if ! command -v curl >/dev/null; then
    printf 'Install curl to download missing tools.\n' >&2
    return 1
  fi
  curl --fail --silent --show-error --location --proto '=https' "$1" -o "$2"
}

platform() {
  if [[ "$(uname -s)" == Linux ]]; then
    case "$(uname -m)" in
      x86_64) printf '%s\n' "$1"; return ;;
      aarch64|arm64) printf '%s\n' "$2"; return ;;
    esac
  fi
  printf 'Install the missing tool manually on this platform.\n' >&2
  return 1
}

verify_download() {
  local filename=$1 checksum=$2
  printf '%s  %s\n' "$checksum" "$filename" | sha256sum --check --status
}

install_tool() {
  local tool=$1 arch release asset checksum
  printf 'Installing %s in %s\n' "$tool" "$tools_dir" >&2
  mkdir -p -- "$tools_dir/bin"
  case "$tool" in
    trivy)
      arch=$(platform 64bit ARM64)
      release=https://github.com/aquasecurity/trivy/releases/download/v0.76.2
      asset="trivy_0.76.2_Linux-$arch.tar.gz"
      download "$release/$asset" "$stage/$asset"
      download "$release/trivy_0.76.2_checksums.txt" "$stage/trivy-checksums"
      checksum=$(awk -v asset="$asset" '$2 == asset {print $1}' "$stage/trivy-checksums")
      verify_download "$stage/$asset" "$checksum"
      tar -xzf "$stage/$asset" -C "$stage" trivy
      install -m 755 "$stage/trivy" "$tools_dir/bin/trivy"
      ;;
    jq)
      arch=$(platform amd64 arm64)
      if [[ "$arch" == amd64 ]]; then
        checksum=b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f
      else
        checksum=8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309
      fi
      download "https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-linux-$arch" "$stage/jq"
      verify_download "$stage/jq" "$checksum"
      install -m 755 "$stage/jq" "$tools_dir/bin/jq"
      ;;
    semgrep)
      UV_TOOL_DIR="$tools_dir/uv-tools" UV_TOOL_BIN_DIR="$tools_dir/bin" uv tool install "semgrep==1.190.0"
      ;;
    uv)
      download https://astral.sh/uv/install.sh "$stage/install-uv.sh"
      UV_UNMANAGED_INSTALL="$tools_dir/bin" sh "$stage/install-uv.sh"
      ;;
    node)
      arch=$(platform x64 arm64)
      release=https://nodejs.org/dist/v22.23.4
      asset="node-v22.23.4-linux-$arch.tar.xz"
      download "$release/$asset" "$stage/$asset"
      download "$release/SHASUMS256.txt" "$stage/node-checksums"
      checksum=$(awk -v asset="$asset" '$2 == asset {print $1}' "$stage/node-checksums")
      verify_download "$stage/$asset" "$checksum"
      tar -xJf "$stage/$asset" -C "$stage"
      mkdir -p -- "$tools_dir/node"
      cp -a -- "$stage/${asset%.tar.xz}/." "$tools_dir/node/"
      ;;
  esac
  hash -r
}

check_tool() {
  if ! "$1" --version >/dev/null 2>&1; then
    install_tool "$1"
  fi
  "$1" --version >&2
}

checkout=
cves_out=cves.json
functions_out=functions.json
reachability_out=reachability.json
compat_out=compat.json
decisions_out=decisions.json
deferred_out=deferred-cves.json
exploit_out=exploitability.json
rules_out=rules
rules_result_out=rules.json
upgrades_out=upgrades.json
migrations_out=migrations.json
mitigations_out=mitigations.json
validation_out=validation
apply=
publish=
publish_out=published.json
max_open=()
entry=dist
verify=()
dynamic=()
exclude=()
build=()
test=()
while (($#)); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --verify-code) verify=(--verify-code); shift ;;
    --dynamic) dynamic=(--dynamic); shift ;;
    --apply-upgrades) apply=1; shift ;;
    --publish) publish=1; shift ;;
    --checkout|--cves-out|--functions-out|--reachability-out|--compat-out|--decisions-out|--deferred-out|\
    --exploit-out|--rules-out|--rules-result-out|--upgrades-out|--migrations-out|--mitigations-out|--validation-out|--publish-out|--max-open-prs|--entry|--exclude-packages|--build|--test|--agent-command|--llm-command|--model)
      if (($# < 2)) || [[ -z "$2" || "$2" == --* ]]; then
        printf 'Missing value for %s\n' "$1" >&2
        exit 2
      fi
      case "$1" in
        --checkout) checkout=$2 ;;
        --cves-out) cves_out=$2 ;;
        --functions-out) functions_out=$2 ;;
        --reachability-out) reachability_out=$2 ;;
        --compat-out) compat_out=$2 ;;
        --decisions-out) decisions_out=$2 ;;
        --deferred-out) deferred_out=$2 ;;
        --exploit-out) exploit_out=$2 ;;
        --rules-out) rules_out=$2 ;;
        --rules-result-out) rules_result_out=$2 ;;
        --upgrades-out) upgrades_out=$2 ;;
        --migrations-out) migrations_out=$2 ;;
        --mitigations-out) mitigations_out=$2 ;;
        --validation-out) validation_out=$2 ;;
        --publish-out) publish_out=$2 ;;
        --max-open-prs) max_open=(--max-open-prs "$2") ;;
        --entry) entry=$2 ;;
        --exclude-packages) exclude=(--exclude-packages "$2") ;;
        --build) build=(--build "$2") ;;
        --test) test=(--test "$2") ;;
        --agent-command) export VF_EXTRACT_AGENT_COMMAND="$2" ;;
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
if [[ -n "$publish" && -z "$apply" ]]; then
  printf -- '--publish needs --apply-upgrades, so that there is a validation to publish.\n' >&2
  exit 2
fi
outputs=("$cves_out" "$functions_out" "$reachability_out" "$compat_out" "$decisions_out" "$deferred_out" "$exploit_out" "$rules_result_out")
if [[ -n "$apply" ]]; then
  outputs+=("$upgrades_out" "$migrations_out" "$mitigations_out" "$validation_out")
fi
if [[ -n "$publish" ]]; then
  outputs+=("$publish_out")
fi
checked=()
for output in "${outputs[@]}"; do
  if [[ ! -d "$(dirname -- "$output")" || ( -d "$output" && "$output" != "$validation_out" ) ]]; then
    printf 'Expected a file path with an existing parent: %s\n' "$output" >&2
    exit 2
  fi
  for previous in "${checked[@]}"; do
    if [[ "$(realpath -m -- "$output")" == "$(realpath -m -- "$previous")" ||
          "$output" -ef "$previous" ]]; then
      printf 'Choose distinct paths for the output files.\n' >&2
      exit 2
    fi
  done
  checked+=("$output")
done

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stage=$(mktemp -d)
timings=()
current=
# Ends the stage that is running and starts the next one.
start_stage() {
  local now=${EPOCHREALTIME/[.,]/}
  if [[ -n "$current" ]]; then
    timings+=("$(printf '| %s | %d.%d |' "$current" $(((now - since) / 1000000)) $(((now - since) / 100000 % 10)))")
  fi
  current=$1
  since=$now
}
finish() {
  start_stage ''
  printf '\nTime per stage:\n'
  # GitHub Actions shows this file on the page of the run.
  printf '%s\n' '| Stage | Seconds |' '| --- | ---: |' "${timings[@]}" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  rm -rf -- "$stage"
}
trap finish EXIT
start_stage 'install tools'
tools_dir=${XDG_CACHE_HOME:-"$HOME/.cache"}/ctpr
export PATH="$tools_dir/bin:$tools_dir/node/bin:$HOME/.local/bin:$PATH"
check_tool uv
check_tool jq
check_tool trivy
if ! node -e 'process.exit(process.versions.node.split(".")[0] < 22 ? 1 : 0)' 2>/dev/null ||
   ! npm --version >/dev/null 2>&1; then
  install_tool node
fi
node --version >&2
npm --version >&2
jelly="$repo_dir/node_modules/.bin/jelly"
if ! "$jelly" --version >/dev/null 2>&1; then
  npm ci --include=dev --prefix "$repo_dir"
fi
"$jelly" --version >&2
if [[ -f "$checkout/package-lock.json" && ! -d "$checkout/node_modules" ]]; then
  npm ci --ignore-scripts --prefix "$checkout"
fi
run=(uv run --locked --project "$repo_dir/vf-extract")

start_stage scan
"${run[@]}" ctpr-scan "$checkout" > "$stage/cves.json"
jq -c '.[]' "$stage/cves.json" > "$stage/queue.jsonl"
cp -- "$stage/cves.json" "$cves_out"

start_stage extract
failed=0
mkdir -- "$stage/results"
extract_cve() {
  local cve=$1 out=$2 status=0
  "${run[@]}" vf-extract "${verify[@]}" - <<< "$cve" > "$out" || status=$?
  if ((status)); then
    jq -c --argjson status "$status" \
      '{id, package, installedVersion, error: "Extraction failed", exitCode: $status}' \
      <<< "$cve" > "$out"
    : > "$stage/extract-failed"
  fi
}
# Mostly waits on npm, GitHub and the LLM, so 8 run at once. Numbered files keep the order of the scan.
pids=()
while IFS= read -r cve; do
  i=${#pids[@]}
  if ((i >= 8)); then
    wait "${pids[i - 8]}"
  fi
  extract_cve "$cve" "$(printf '%s/results/%06d.json' "$stage" "$i")" &
  pids+=("$!")
done < "$stage/queue.jsonl"
for pid in "${pids[@]}"; do
  wait "$pid"
done
if [[ -e "$stage/extract-failed" ]]; then
  failed=1
fi

find "$stage/results" -name '*.json' -print0 | sort -z | xargs -0r cat -- | jq -s '.' > "$functions_out"
printf 'CVEs: %s\nExtraction results: %s\n' "$cves_out" "$functions_out"
start_stage check
# Each step writes to the stage first, so a failed step does not leave a partial file.
"${run[@]}" ctpr check "$checkout" --functions "$functions_out" --entry "$entry" "${exclude[@]}" "${verify[@]}" "${dynamic[@]}" "${test[@]}" > "$stage/reachability.json"
cp -- "$stage/reachability.json" "$reachability_out"
printf 'Reachability results: %s\n' "$reachability_out"

start_stage exploit
"${run[@]}" ctpr exploit --reachability "$reachability_out" > "$stage/exploitability.json"
cp -- "$stage/exploitability.json" "$exploit_out"
printf 'Exploitability: %s\n' "$exploit_out"

start_stage compat
"${run[@]}" ctpr compat "$checkout" --cves "$cves_out" --entry "$entry" "${exclude[@]}" "${build[@]}" "${test[@]}" > "$stage/compat.json"
cp -- "$stage/compat.json" "$compat_out"
printf 'Upgrade results: %s\n' "$compat_out"

start_stage decide
"${run[@]}" ctpr decide --reachability "$reachability_out" --compat "$compat_out" \
  --deferred-out "$stage/deferred.json" > "$stage/decisions.json"
cp -- "$stage/decisions.json" "$decisions_out"
cp -- "$stage/deferred.json" "$deferred_out"
printf 'Decisions: %s\nDeferred CVEs: %s\n' "$decisions_out" "$deferred_out"

if jq -e 'any(.action == "mitigate")' "$decisions_out" >/dev/null; then
  start_stage rule
  check_tool semgrep
  "${run[@]}" ctpr rule "$checkout" --decisions "$decisions_out" --reachability "$reachability_out" \
    --entry "$entry" --rules-out "$rules_out" > "$stage/rules.json" || failed=1
  if [[ -s "$stage/rules.json" ]]; then
    cp -- "$stage/rules.json" "$rules_result_out"
    printf 'Semgrep rules: %s (results: %s)\n' "$rules_out" "$rules_result_out"
  fi
else
  # An empty result, so that a file from an earlier run does not sit next to these decisions.
  printf '[]\n' > "$rules_result_out"
fi

if [[ -n "$apply" ]]; then
  if jq -e 'any(.action == "migrate" or .action == "mitigate")' "$decisions_out" >/dev/null \
      && [[ -z "${VF_EXTRACT_AGENT_COMMAND:-}" ]]; then
    printf 'A decision is migrate or mitigate: pass --agent-command or set VF_EXTRACT_AGENT_COMMAND.\n' >&2
    exit 2
  fi
  if [[ -n "$publish" ]]; then
    # Before any change, so that publish commits only the files that the remediation adds.
    git -C "$checkout" ls-files -z --others --exclude-standard > "$stage/untracked-before"
  fi
  start_stage upgrade
  "${run[@]}" ctpr upgrade "$checkout" --decisions "$decisions_out" > "$stage/upgrades.json"
  cp -- "$stage/upgrades.json" "$upgrades_out"
  printf 'Applied upgrades: %s\n' "$upgrades_out"
  if jq -e 'any(.status != "upgraded")' "$stage/upgrades.json" >/dev/null; then
    failed=1
  fi
  revise=()
  if jq -e 'any(.action == "migrate")' "$decisions_out" >/dev/null; then
    start_stage migrate
    # Agent B installs the target and edits the code. validate runs it again on a failed attempt.
    migrate=("${run[@]}" ctpr migrate "$(realpath -- "$checkout")" --decisions "$(realpath -- "$decisions_out")"
             --compat "$(realpath -- "$compat_out")" --reachability "$(realpath -- "$reachability_out")")
    "${migrate[@]}" > "$stage/migrations.json" || failed=1
    cp -- "$stage/migrations.json" "$migrations_out"
    printf 'Migrations: %s\n' "$migrations_out"
    revise=("$(printf '%q ' "${migrate[@]}" --retry)")
  fi
  if jq -e 'any(.action == "mitigate")' "$decisions_out" >/dev/null; then
    start_stage mitigate
    # Agent C edits the code that Agent A's rule flags. validate runs it again on a failed attempt.
    mitigate=("${run[@]}" ctpr mitigate "$(realpath -- "$checkout")" --decisions "$(realpath -- "$decisions_out")"
              --reachability "$(realpath -- "$reachability_out")" --rules "$(realpath -- "$rules_out")")
    "${mitigate[@]}" > "$stage/mitigations.json" || failed=1
    cp -- "$stage/mitigations.json" "$mitigations_out"
    printf 'Mitigations: %s\n' "$mitigations_out"
    revise+=("$(printf '%q ' "${mitigate[@]}" --retry)")
  fi
  start_stage validate
  # A failed attempt reruns each agent, one after the other.
  if ((${#revise[@]})); then
    revise=(--revise "$(IFS=';'; printf '%s' "${revise[*]}")")
  fi
  # Only the attempt folders, so a run never leaves an older attempt behind.
  mkdir -p -- "$validation_out"
  rm -rf -- "$validation_out"/attempt-[123]
  "${run[@]}" ctpr validate "$checkout" --decisions "$decisions_out" --functions "$functions_out" \
    --entry "$entry" "${exclude[@]}" --rules "$(realpath -- "$rules_out")" --out "$validation_out" "${build[@]}" "${test[@]}" "${revise[@]}" > "$stage/validation.json"
  cp -- "$stage/validation.json" "$validation_out/validation.json"
  printf 'Validation: %s (%s)\n' "$validation_out/validation.json" "$(jq -r .status "$stage/validation.json")"
  if [[ "$(jq -r .status "$stage/validation.json")" == failed ]]; then
    failed=1
  fi
  if [[ -n "$publish" ]]; then
    start_stage publish
    "${run[@]}" ctpr publish "$checkout" --decisions "$decisions_out" \
      --validation "$validation_out/validation.json" --untracked-before "$stage/untracked-before" \
      --reachability "$reachability_out" --compat "$compat_out" --exploitability "$exploit_out" "${max_open[@]}" \
      > "$stage/published.json"
    cp -- "$stage/published.json" "$publish_out"
    printf 'Published: %s\n' "$publish_out"
    jq -r '.[] | "  \(.kind) \(.status): \(.url // .reason // .title)"' "$stage/published.json"
  fi
fi
exit "$failed"
