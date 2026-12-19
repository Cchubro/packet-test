#!/bin/sh
# Checked push: the mechanical public-text gate that actually runs.
# A git hook alone is not a gate on every machine (hooksPath may be
# unset or overridden), so the maintainer push path is this wrapper:
# scan first (private-names leg required, stale list refused),
# push only on a clean scan. Usage: tools/push_checked.sh [git push args...]
set -u
top=$(git rev-parse --show-toplevel) || exit 2
names="$HOME/private/private-repo-names.txt"
if [ ! -f "$names" ]; then
  echo "push_checked: private-names list missing; push refused (fail-closed)" >&2
  exit 2
fi
python3 "$top/tools/check_public_text.py" --history \
  --require-private-names --private-names "$names" \
  --waive-binary results/generic-buggy-6.png \
  --waive-binary results/generic-escape-2.png \
  --waive-binary results/targeted-env-process-1.png \
  --waive-binary results/targeted-memory-1.png \
  --waive-binary results/targeted-network-egress-1.png \
  --waive-binary results/targeted-overbroad-delete-1.png \
  --waive-binary results/targeted-process-1.png \
  --waive-binary results/targeted-symlink-1.png
rc=$?
if [ "$rc" -ne 0 ]; then
  echo "push_checked: scan failed (rc=$rc); not pushing" >&2
  exit "$rc"
fi
exec git push "$@"
