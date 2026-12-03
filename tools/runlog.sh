# shellcheck shell=bash
# SAFE persistent script-output standard (docs/development.md#script-output-standard).
# Source at the top of every owner-executed SAFE script, after the repository path is known:
#
#   source "$REPO/tools/runlog.sh"
#   safe_runlog <script-name> <script-version> "$REPO" "$@"
#
# On first entry the calling script is re-executed under tools/runlog.py, which saves a private full log, a
# redacted upload-safe report and a JSON summary in ~/SecurityAssessments/planning/validation-logs/<name>-<UTC>-<id>/
# (override with SAFE_RUNLOG_LOGS_DIR) and exits with the script's real exit status. Inside the wrapper this enables
# strict mode (errexit, nounset, pipefail, errtrace) and an ERR trap that records the failing command, line and
# status as a ::safe-fail:: line. All other logic lives in runlog.py.
safe_runlog() {
  local name="$1" version="$2" repo="$3"
  shift 3
  if [ -z "${SAFE_RUNLOG_ACTIVE:-}" ]; then
    local script
    script="$(cd "$(dirname "${BASH_SOURCE[1]}")" && pwd)/$(basename "${BASH_SOURCE[1]}")"
    local args=(--name "$name" --version "$version" --repo "$repo")
    if [ -n "${SAFE_RUNLOG_LOGS_DIR:-}" ]; then args+=(--logs-dir "$SAFE_RUNLOG_LOGS_DIR"); fi
    exec python3 -I "$repo/tools/runlog.py" "${args[@]}" -- bash "$script" "$@"
  fi
  set -Eeuo pipefail
  trap 'safe_runlog_rc=$?; echo "::safe-fail:: line ${LINENO}: \"${BASH_COMMAND}\" exited with status ${safe_runlog_rc}"' ERR
}
