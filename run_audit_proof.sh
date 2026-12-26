#!/usr/bin/env bash
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_FILE="${1:-/tmp/zip_deep_audit_proof.txt}"
RAW_LOG="$(mktemp "${TMPDIR:-/tmp}/zip_audit_raw.XXXXXX.log")"
trap 'rm -f "$RAW_LOG"' EXIT
PYTHON_BIN="${PYTHON_BIN:-python3}"
START_NS="$("$PYTHON_BIN" -c 'import time; print(time.monotonic_ns())')"
(cd "$SCRIPT_DIR" && "$PYTHON_BIN" -m unittest test_zip_deep_audit.py -v) >"$RAW_LOG" 2>&1
RC=$?
END_NS="$("$PYTHON_BIN" -c 'import time; print(time.monotonic_ns())')"
DUR="$("$PYTHON_BIN" -c "print(f'{($END_NS - $START_NS) / 1e9:.3f}')")"
PASS="$(grep -cE '^test_.* \.\.\. ok$' "$RAW_LOG" || true)"
FAIL="$(grep -cE '^(FAIL|ERROR): ' "$RAW_LOG" || true)"
STATUS="BESTANDEN"; [ "$RC" -ne 0 ] && STATUS="FEHLGESCHLAGEN"
{
  echo "=== ZIP Deep Audit – Lokaler Prüfbeleg (macOS) ==="
  echo "Zeitstempel (UTC): $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "Verzeichnis:       $SCRIPT_DIR"
  echo "Python:            $("$PYTHON_BIN" --version 2>&1)"
  echo "Status:            $STATUS"
  echo "Exit-Code:         $RC"
  echo "Dauer (Sek.):      $DUR"
  echo "Tests OK:          $PASS"
  echo "FAIL/ERROR:        $FAIL"
  echo ""
  cat "$RAW_LOG"
} >"$REPORT_FILE"
echo "Status: $STATUS | Exit-Code: $RC | Dauer: ${DUR}s | Report: $REPORT_FILE"
exit "$RC"
