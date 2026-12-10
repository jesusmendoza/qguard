#!/usr/bin/env bash
set -euo pipefail

SCAN_PATH="${INPUT_PATH:-.}"
TLS_HOST="${INPUT_TLS_HOST:-}"
FORMAT="${INPUT_FORMAT:-markdown}"
FAIL_ON="${INPUT_FAIL_ON:-}"
COMMENT_PR="${INPUT_COMMENT_PR:-false}"
GITHUB_TOKEN="${INPUT_GITHUB_TOKEN:-}"

REPORT_FILE="/tmp/qguard-report.${FORMAT}"
CMD_ARGS=("--format" "$FORMAT")

if [ -n "$FAIL_ON" ]; then
  CMD_ARGS+=("--fail-on" "$FAIL_ON")
fi

set +e
if [ -n "$TLS_HOST" ]; then
  qguard scan-tls "$TLS_HOST" "${CMD_ARGS[@]}" > "$REPORT_FILE"
  EXIT_CODE=$?
else
  qguard scan-path "$SCAN_PATH" "${CMD_ARGS[@]}" > "$REPORT_FILE"
  EXIT_CODE=$?
fi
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
