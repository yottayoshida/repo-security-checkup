#!/bin/sh
cd "$(dirname "$0")" || exit 1
logs=$(mktemp -d) || exit 1
export logs
for file in test_*.py; do
  sed -n "s/^class \([A-Za-z]*\)(.*Test.*).*/${file%.py}.\1/p" "$file"
done > "$logs/classes"
xargs -P 6 -n 1 sh -c 'python3 -B -m unittest "$0" > "$logs/$0" 2>&1 || touch "$logs/$0.failed"' < "$logs/classes"
failed=0
while read -r class; do
  if [ -e "$logs/$class.failed" ] || ! grep -q '^Ran [1-9]' "$logs/$class"; then
    failed=1
    echo "FAILED $class"
    cat "$logs/$class"
  else
    echo "ok $class: $(grep '^Ran ' "$logs/$class")"
  fi
done < "$logs/classes"
[ -s "$logs/classes" ] || failed=1
exit "$failed"
