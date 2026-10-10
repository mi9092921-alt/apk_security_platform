#!/usr/bin/env bash
# Fake analyzeHeadless test double. Real Ghidra CLI syntax is
# approximated closely enough to prove the runner's command construction,
# arg parsing, log-writing, and marker conventions are correct — this
# script is executed as a REAL subprocess by ghidra_headless_runner, not
# mocked out, so subprocess.run()/timeout/exit-code handling is genuinely
# exercised.
#
# Behavior is driven by the binary filename passed to -import:
#   *_trigger_fail*      -> exits 1, no success markers written
#   *_trigger_timeout*    -> sleeps far longer than any reasonable timeout
#   *_trigger_fatal*      -> exit 0 but writes a FATAL_ERROR marker in the log
#   *_trigger_no_postscript* -> import succeeds but no post-script marker/output written
#   anything else          -> full success: import + post-script + output artifact

set -euo pipefail

PROJECT_DIR=""
LOG_PATH=""
SCRIPTLOG_PATH=""
IMPORT_PATH=""
OUTPUT_DIR=""

args=("$@")
i=0
while [ $i -lt ${#args[@]} ]; do
  case "${args[$i]}" in
    -import) IMPORT_PATH="${args[$((i+1))]}"; i=$((i+2));;
    -log) LOG_PATH="${args[$((i+1))]}"; i=$((i+2));;
    -scriptlog) SCRIPTLOG_PATH="${args[$((i+1))]}"; i=$((i+2));;
    -postScript)
      # postScript is followed by script name, then our fake extra arg (OUTPUT_DIR)
      OUTPUT_DIR="${args[$((i+2))]}"
      i=$((i+3));;
    *) i=$((i+1));;
  esac
done

# First two positional args are project_dir and project_name.
PROJECT_DIR="$1"

mkdir -p "$PROJECT_DIR"

if [[ "$IMPORT_PATH" == *"trigger_timeout"* ]]; then
  sleep 120
  exit 0
fi

if [[ "$IMPORT_PATH" == *"trigger_fail"* ]]; then
  echo "ERROR Abort due to Headless analyzer error: unsupported format" >> "$LOG_PATH"
  exit 1
fi

echo "INFO  REPORT: Import succeeded (HeadlessAnalyzer)" >> "$LOG_PATH"

if [[ "$IMPORT_PATH" == *"trigger_fatal"* ]]; then
  echo "ERROR Abort due to Headless analyzer error: analysis crashed mid-way" >> "$LOG_PATH"
  exit 0
fi

echo "INFO  REPORT: Analysis succeeded for file: $IMPORT_PATH (HeadlessAnalyzer)" >> "$LOG_PATH"

if [[ "$IMPORT_PATH" == *"trigger_no_postscript"* ]]; then
  exit 0
fi

echo "GHIDRA_SCRIPT_COMPLETE" >> "$SCRIPTLOG_PATH"
if [ -n "$OUTPUT_DIR" ]; then
  mkdir -p "$OUTPUT_DIR"
  echo '{"decompiled": true}' > "$OUTPUT_DIR/decompiled.json"
fi
exit 0
