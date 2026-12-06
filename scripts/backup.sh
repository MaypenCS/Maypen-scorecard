#!/usr/bin/env bash
# Maypen Scorecard: make a timestamped copy of the SQLite database.
#
# Usage:  scripts/backup.sh [DB_PATH] [BACKUP_DIR]
#
#   DB_PATH     default: $SCORECARD_DB, else /opt/maypen-scorecard/data/scorecard.db
#   BACKUP_DIR  default: $SCORECARD_BACKUP_DIR, else /var/backups/maypen-scorecard
#
# Uses SQLite's online backup (the sqlite3 CLI's ".backup", or Python's
# sqlite3 backup API when the CLI isn't installed), so it is safe to run while
# the app is up. The copy is integrity-checked, and its path is the only thing
# printed on stdout; progress and errors go to stderr. Exit code is non-zero
# on any failure, and a failed copy is removed.
#
# The copy holds scan history and salted IP hashes, so the folder and file are
# created readable by the owner only. Nothing is ever deleted except a failed
# copy made by this run.
set -euo pipefail

DB="${1:-${SCORECARD_DB:-/opt/maypen-scorecard/data/scorecard.db}}"
DEST="${2:-${SCORECARD_BACKUP_DIR:-/var/backups/maypen-scorecard}}"
PYTHON="${PYTHON:-python3}"

die() { echo "backup.sh: $*" >&2; exit 1; }

[ -f "$DB" ] || die "database not found: $DB"
[ -r "$DB" ] || die "database not readable (run with sudo?): $DB"

umask 077
mkdir -p "$DEST" || die "cannot create backup folder: $DEST"

ts="$(date -u +%Y-%m-%d_%H%M%SZ)"
out="$DEST/scorecard_${ts}.db"
[ -e "$out" ] && die "backup already exists, not overwriting: $out"

cleanup_failed() { rm -f -- "$out"; }

use_cli=1
if [ "${SCORECARD_BACKUP_NO_CLI:-}" = "1" ] || ! command -v sqlite3 >/dev/null 2>&1; then
  use_cli=0
fi

if [ "$use_cli" = "1" ]; then
  case "$out" in
    *"'"*) die "backup path must not contain a single quote: $out" ;;
  esac
  echo "backup.sh: sqlite3 .backup $DB -> $out" >&2
  if ! sqlite3 "$DB" ".timeout 10000" ".backup '$out'"; then
    cleanup_failed; die "sqlite3 .backup failed"
  fi
  check="$(sqlite3 "$out" "PRAGMA integrity_check;" 2>&1)" || true
else
  command -v "$PYTHON" >/dev/null 2>&1 || die "neither sqlite3 nor $PYTHON is available"
  echo "backup.sh: python sqlite3 backup $DB -> $out" >&2
  if ! "$PYTHON" - "$DB" "$out" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=10)  # existence checked above
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.close()
src.close()
PY
  then
    cleanup_failed; die "python sqlite3 backup failed"
  fi
  check="$("$PYTHON" - "$out" <<'PY' 2>&1
import sqlite3, sys
print(sqlite3.connect(sys.argv[1]).execute("PRAGMA integrity_check").fetchone()[0])
PY
)" || true
fi

if [ "$check" != "ok" ]; then
  cleanup_failed
  die "integrity check failed on the copy: $check"
fi

echo "$out"
