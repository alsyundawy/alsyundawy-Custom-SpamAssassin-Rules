#!/usr/bin/env bash
set -euo pipefail

# Deploy SpamAssassin 4.0.2 custom rulesets, .pre configs, and plugins to /etc/mail/spamassassin.
# Usage:
#   ./deploy.sh [--target /etc/mail/spamassassin] [--skip-stock] [--dry-run]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="/etc/mail/spamassassin"
SKIP_STOCK=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./deploy.sh [OPTIONS]

Options:
  --target DIR   Destination SpamAssassin directory (default: /etc/mail/spamassassin)
  --skip-stock   Skip upstream distro stock rules (10_*..73_* and 56_KAM.cf) when using sa-update channels
  --dry-run      Print actions without modifying the target directory
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 && -n "$2" ]] || {
        echo "Error: --target requires a directory path" >&2
        exit 2
      }
      TARGET_DIR="$2"
      shift 2
      ;;
    --skip-stock)
      SKIP_STOCK=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %q' "$1"
    shift
    for arg in "$@"; do
      printf ' %q' "$arg"
    done
    printf '\n'
  else
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && -d "$TARGET_DIR" && -n "$(ls -A "$TARGET_DIR" 2>/dev/null || true)" ]]; then
  backup_dir="${TARGET_DIR}.backup.$(date +%Y%m%d-%H%M%S)"
  echo "Creating backup at $backup_dir ..."
  cp -a "$TARGET_DIR" "$backup_dir"
fi

run_cmd mkdir -p "$TARGET_DIR" "$TARGET_DIR/plugins"

# 1. Copy .pre files & root addon plugins
shopt -s nullglob
for file in "$SCRIPT_DIR"/*.pre "$SCRIPT_DIR"/Esp.pm "$SCRIPT_DIR"/AttachmentDetail.pm "$SCRIPT_DIR"/ScriptInfo.pm "$SCRIPT_DIR"/ASCII.pm; do
  run_cmd cp -f "$file" "$TARGET_DIR/"
done

# 2. Copy From* plugins into plugins/
for file in "$SCRIPT_DIR"/plugins/*.pm; do
  run_cmd cp -f "$file" "$TARGET_DIR/plugins/"
done

# 3. Copy .cf rules (optionally skip stock files managed by sa-update)
for file in "$SCRIPT_DIR"/*.cf; do
  base="$(basename "$file")"
  if [[ "$SKIP_STOCK" -eq 1 && "$base" =~ ^((10|20|23|25|30|50_scores|60|73)_|56_KAM\.cf$) ]]; then
    continue
  fi
  run_cmd cp -f "$file" "$TARGET_DIR/"
done
shopt -u nullglob

# 4. Copy channel.d configs if present
if [[ -d "$SCRIPT_DIR/channel.d" ]]; then
  run_cmd mkdir -p "$TARGET_DIR/channel.d"
  run_cmd cp -rf "$SCRIPT_DIR/channel.d/." "$TARGET_DIR/channel.d/"
fi

# 5. Remove deprecated/deduplicated legacy files in target if present
deprecated_files=(
  alsyundawy-custom.cf
  50_pettingers.cf
  80_phishing.cf
  81_spf_softfail.cf
  99_misc.cf
  51_ercperules.cf
  ercpe-rules.cf
  54_mime_validate.cf
  98_blackisted_rules.cf
  55_headers.cf
  custom.cf
  pmg-scores.cf
)
for legacy in "${deprecated_files[@]}"; do
  if [[ -e "$TARGET_DIR/$legacy" ]]; then
    run_cmd rm -f "$TARGET_DIR/$legacy"
  fi
done

echo "Deploy complete. Next, run:"
echo "  spamassassin --lint && echo OK"
printf '%s\n' "  spamassassin -D --lint 2>&1 | grep -E '(^| )(warn|error):'"
