#!/usr/bin/env bash
set -euo pipefail

COMMAND="${INPUT_COMMAND:-scan-path}"
SCAN_PATH="${INPUT_PATH:-.}"
TLS_HOST="${INPUT_TLS_HOST:-}"
FORMAT="${INPUT_FORMAT:-markdown}"
FAIL_ON="${INPUT_FAIL_ON:-}"
COMMENT_PR="${INPUT_COMMENT_PR:-false}"
GITHUB_TOKEN="${INPUT_GITHUB_TOKEN:-}"
ENTROPY_PATH="${INPUT_ENTROPY_PATH:-}"
ENTROPY_ENCODING="${INPUT_ENTROPY_ENCODING:-}"
ENTROPY_FAIL_ON_DUPLICATES="${INPUT_ENTROPY_FAIL_ON_DUPLICATES:-false}"
ENTROPY_REQUIRE_SAMPLES="${INPUT_ENTROPY_REQUIRE_SAMPLES:-}"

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

REPORT_FILE="/tmp/qguard-report.${FORMAT}"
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
  echo "report-file=$REPORT_FILE" >> "$GITHUB_OUTPUT"
fi

if [ "$COMMENT_PR" = "true" ] && [ -n "$GITHUB_TOKEN" ] && [ -n "${GITHUB_EVENT_PATH:-}" ]; then
  python3 - "$REPORT_FILE" <<'PYEOF'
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
