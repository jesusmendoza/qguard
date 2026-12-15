#!/usr/bin/env bash
set -euo pipefail

# The GitHub runner retains hyphens in INPUT_* names. Shell variable names
# cannot contain them, so read those inputs from the process environment.
# Keep underscore aliases for existing direct Docker invocations.
read_input() {
  local name="$1"
  local fallback="INPUT_${name//-/_}"
  printenv "INPUT_$name" || printf '%s' "${!fallback:-}"
}

COMMAND="${INPUT_COMMAND:-scan-path}"
SCAN_PATH="${INPUT_PATH:-.}"
TLS_HOST="$(read_input TLS-HOST)"
FORMAT="${INPUT_FORMAT:-markdown}"
FAIL_ON="$(read_input FAIL-ON)"
COMMENT_PR="$(read_input COMMENT-PR)"
GITHUB_TOKEN="$(read_input GITHUB-TOKEN)"
ENTROPY_PATH="$(read_input ENTROPY-PATH)"
ENTROPY_ENCODING="$(read_input ENTROPY-ENCODING)"
ENTROPY_FAIL_ON_DUPLICATES="$(read_input ENTROPY-FAIL-ON-DUPLICATES)"
ENTROPY_REQUIRE_SAMPLES="$(read_input ENTROPY-REQUIRE-SAMPLES)"

# Backwards compatibility: tls-host used to select the TLS command implicitly.
if [ "$COMMAND" = "scan-path" ] && [ -n "$TLS_HOST" ]; then
  COMMAND="scan-tls"
fi

case "$COMMAND" in
  scan-path|scan-tls|scan-entropy) ;;
  *)
    echo "Unsupported qguard command: $COMMAND" >&2
    exit 2
    ;;
esac

case "$FORMAT" in
  terminal|json|markdown|sarif) ;;
  *)
    echo "Unsupported report format: $FORMAT" >&2
    exit 2
    ;;
esac

if [ "$COMMAND" = "scan-tls" ] && [ -z "$TLS_HOST" ]; then
  echo "tls-host is required for command: scan-tls" >&2
  exit 2
fi

if [ "$COMMAND" = "scan-entropy" ]; then
  case "$ENTROPY_ENCODING" in
    hex|base64) ;;
    *)
      echo "entropy-encoding must be hex or base64 for command: scan-entropy" >&2
      exit 2
      ;;
  esac
  # scan-entropy supports only terminal and json; markdown/sarif map to json.
  if [ "$FORMAT" != "json" ] && [ "$FORMAT" != "terminal" ]; then
    FORMAT="json"
  fi
fi

# GitHub maps the container working directory to the runner workspace.
# A relative path works on both sides of the mount.
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  REPORT_FILE="$(mktemp "qguard-report-XXXXXXXX.$FORMAT")"
else
  REPORT_FILE="/tmp/qguard-report.$FORMAT"
fi
CMD_ARGS=("--format" "$FORMAT")

if [ "$COMMAND" != "scan-entropy" ] && [ -n "$FAIL_ON" ]; then
  CMD_ARGS+=("--fail-on" "$FAIL_ON")
fi

if [ "$COMMAND" = "scan-entropy" ]; then
  ENTROPY_TARGET="${ENTROPY_PATH:-$SCAN_PATH}"
  CMD_ARGS+=("--encoding" "$ENTROPY_ENCODING")
  if [ "$ENTROPY_FAIL_ON_DUPLICATES" = "true" ]; then
    CMD_ARGS+=("--fail-on-duplicates")
  fi
  if [ -n "$ENTROPY_REQUIRE_SAMPLES" ]; then
    CMD_ARGS+=("--require-samples" "$ENTROPY_REQUIRE_SAMPLES")
  fi
fi

set +e
case "$COMMAND" in
  scan-tls)
    qguard scan-tls "$TLS_HOST" "${CMD_ARGS[@]}" > "$REPORT_FILE"
    ;;
  scan-entropy)
    qguard scan-entropy "$ENTROPY_TARGET" "${CMD_ARGS[@]}" > "$REPORT_FILE"
    ;;
  *)
    qguard scan-path "$SCAN_PATH" "${CMD_ARGS[@]}" > "$REPORT_FILE"
    ;;
esac
EXIT_CODE=$?
set -e

cat "$REPORT_FILE"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  chmod 644 "$REPORT_FILE"
  echo "report-file=$REPORT_FILE" >> "$GITHUB_OUTPUT"
fi

if [ "$COMMENT_PR" = "true" ] && [ -n "$GITHUB_TOKEN" ] && [ -n "${GITHUB_EVENT_PATH:-}" ]; then
  INPUT_GITHUB_TOKEN="$GITHUB_TOKEN" python3 -I - "$REPORT_FILE" <<'PYEOF'
import json, os, sys, urllib.request

report_path = sys.argv[1]
event_path = os.environ.get("GITHUB_EVENT_PATH", "")
token = os.environ.get("INPUT_GITHUB_TOKEN", "")
repo = os.environ.get("GITHUB_REPOSITORY", "")

if not (event_path and os.path.exists(event_path) and token and repo):
    sys.exit(0)

with open(event_path, encoding="utf-8") as f:
    event = json.load(f)

pr = event.get("pull_request")
if not pr:
    sys.exit(0)

pr_number = pr["number"]
with open(report_path, encoding="utf-8") as f:
    body = f.read()

url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
req = urllib.request.Request(
    url,
    data=json.dumps({"body": body}).encode("utf-8"),
    headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "Content-Type": "application/json",
    },
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    resp.read()
PYEOF
fi

exit "$EXIT_CODE"
