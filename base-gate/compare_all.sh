#!/usr/bin/env bash
# Run the kit's base-image comparison for every entry of a base-gate plan (base-gate/plan.py).
#
# Per comparison it writes REPORTS/<id>/decision.json with scripts/evaluate.py, the same
# engine and policy (policy/config.json) the base approval workflow uses:
#   * each image is READ from the first of its plan `sources` (config.json mirrors, then the
#     pinned registry) that serves exactly the pinned digest; sources.txt records which one.
#     If the comparison fails while reading from a source (a mirror that answers the digest
#     check but cannot serve the layers, or credentials one tool does not accept), it is run
#     again from the next source that serves the digest. Reports, decisions and acceptances
#     keep naming the pinned reference;
#   * the executable platform sets must match (drift becomes a BLOCK reason here, as the
#     approval workflow refuses it too);
#   * scripts/compare.sh: Syft, Grype, diffoci and the file inventory on every platform;
#   * an "added" pin is compared with itself: reports/previous.digest makes evaluate.py run in
#     self-comparison mode, which lists the image's absolute findings as attention reasons.
# Never runs image contents. Needs the base toolset (ci/install_verified_tools.py --kind base)
# and, for private GHCR images, `crane auth login` (read-only token).
#
# Usage: compare_all.sh PLAN.json REPORT_DIR   (run from the repository root)
set -Eeuo pipefail
plan="${1:?plan.json}"
reports="${2:?report directory}"
mkdir -p "$reports"

# Validate the whole plan first (a process substitution would swallow a validation failure).
python3 -I -c '
import json, re, sys
ref = re.compile(r"[a-z0-9.:-]+(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}")
for c in json.load(open(sys.argv[1]))["comparisons"]:
    if not (re.fullmatch(r"c[0-9]+", c["id"]) and ref.fullmatch(c["old_ref"]) and ref.fullmatch(c["new_ref"])):
        sys.exit("malformed plan entry")
    srcs = c.get("sources") or {}
    out = [c["id"], c["old_ref"], c["new_ref"]]
    for side, pinned in (("old", c["old_ref"]), ("new", c["new_ref"])):
        s = srcs.get(side) or [pinned]
        digest = pinned.split("@", 1)[1]
        # Every source must name the pinned digest, and the pinned registry comes last.
        if not (s[-1] == pinned and all(ref.fullmatch(x) and x.endswith("@" + digest) for x in s)):
            sys.exit("malformed plan sources")
        out.append(",".join(s))
    print(*out)
' "$plan" > "$reports/entries.txt"
mapfile -t entries < "$reports/entries.txt"

block() {  # decision file for a comparison that cannot run the engine
  python3 -I -c '
import json, sys
json.dump({"decision": "BLOCK", "block_reasons": [sys.argv[2]], "attention_reasons": [],
           "routine_reasons": [], "review_reasons": []}, open(sys.argv[1], "w"), indent=2)
' "$1/decision.json" "$2"
}

usable_sources() {  # usable_sources DIGEST SOURCE... -> each source serving exactly DIGEST, in order
  local digest="$1" src
  shift
  for src in "$@"; do
    if [[ "$(crane digest "$src" 2>/dev/null)" == "$digest" ]]; then
      printf '%s\n' "$src"
    fi
  done
}

no_source() {  # no_source DIGEST SOURCE...: explain why nothing can be read, then stop
  local digest="$1" pinned="${*: -1}" answer
  shift
  answer="$(crane digest "$pinned" 2>&1)" || true
  echo "no source serves $digest: $*" >&2
  echo "the pinned registry answered for $pinned: $answer" >&2
  exit 1
}

for entry in "${entries[@]}"; do
  read -r id old_ref new_ref old_sources new_sources <<< "$entry"
  dir="$reports/$id"
  rm -rf -- "$dir"
  mkdir -p "$dir"
  printf '\n===== %s: %s -> %s =====\n' "$id" "$old_ref" "$new_ref"
  IFS=',' read -ra old_list <<< "$old_sources"
  IFS=',' read -ra new_list <<< "$new_sources"
  usable_sources "${old_ref##*@}" "${old_list[@]}" > "$dir/old-usable.txt"
  usable_sources "${new_ref##*@}" "${new_list[@]}" > "$dir/new-usable.txt"
  mapfile -t old_usable < "$dir/old-usable.txt"
  mapfile -t new_usable < "$dir/new-usable.txt"
  [[ ${#old_usable[@]} -gt 0 ]] || no_source "${old_ref##*@}" "${old_list[@]}"
  [[ ${#new_usable[@]} -gt 0 ]] || no_source "${new_ref##*@}" "${new_list[@]}"
  # The index is the same document wherever it is read (same digest), so the platform check
  # needs no fallback beyond the first source.
  crane manifest "${old_usable[0]}" > "$dir/old-index.json"
  crane manifest "${new_usable[0]}" > "$dir/candidate-index.json"
  if ! platforms="$(python3 -I scripts/manifest_platforms.py "$dir/old-index.json" "$dir/candidate-index.json" 2> "$dir/platforms.err")"; then
    cat "$dir/platforms.err" >&2
    block "$dir" "platform set cannot be compared: $(tail -n 1 "$dir/platforms.err")"
    continue
  fi
  printf '%s\n' "$platforms" > "$dir/platforms.txt"
  if [[ "$old_ref" == "$new_ref" ]]; then
    printf '%s\n' "${new_ref##*@}" > "$dir/previous.digest"
  fi
  # Attempt k reads each side from its k-th usable source (or its last one): mirrors first,
  # the pinned registry last. Each attempt writes into a fresh directory, so nothing from a
  # failed attempt reaches the evaluation.
  tries=$(( ${#old_usable[@]} > ${#new_usable[@]} ? ${#old_usable[@]} : ${#new_usable[@]} ))
  compared=no
  for (( k = 0; k < tries; k++ )); do
    old_src="${old_usable[$(( k < ${#old_usable[@]} ? k : ${#old_usable[@]} - 1 ))]}"
    new_src="${new_usable[$(( k < ${#new_usable[@]} ? k : ${#new_usable[@]} - 1 ))]}"
    work="$reports/.$id.try$k"
    rm -rf -- "$work"
    mkdir -p "$work"
    cp -p "$dir"/*.json "$dir/platforms.txt" "$work/"
    [[ ! -f "$dir/previous.digest" ]] || cp -p "$dir/previous.digest" "$work/"
    printf 'old %s\nnew %s\n' "$old_src" "$new_src" | tee "$work/sources.txt"
    if OLD_REF="$old_src" CANDIDATE_REF="$new_src" PLATFORMS="$platforms" REPORT_DIR="$work" bash scripts/compare.sh; then
      rm -rf -- "$dir"
      mv -- "$work" "$dir"
      compared=yes
      break
    fi
    echo "comparison reading $old_src and $new_src failed" >&2
    rm -rf -- "$work"
    if (( k + 1 < tries )); then echo 'retrying from the next source that serves the digest' >&2; fi
  done
  if [[ "$compared" != yes ]]; then
    echo "comparison $id failed from every source that serves the pinned digests" >&2
    exit 1
  fi
  python3 -I scripts/evaluate.py --report-dir "$dir" --platforms "$platforms" --candidate-ref "$new_ref" \
    > "$dir/evaluate.json"
done
