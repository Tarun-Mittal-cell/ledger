set -eu
# Certus writes .certus/history under its target. Only a disposable copy is writable.
mkdir -p "$HOME" /tmp/project
cp -R /repo/. /tmp/project/
cd /tmp/project
if ! certus scan . --no-clone --output /tmp/report.json >/tmp/log 2>&1; then
  echo "Certus CLI failed before completing the local scan." >&2
  grep -Eo 'EACCES|EROFS|ENOENT|ENOSPC|ETIMEDOUT|TypeError|RangeError|SyntaxError|ERR_[A-Z_]+' /tmp/log | sort -u >&2 || :
  exit 2
fi
cat /tmp/report.json
