#!/bin/bash
# Local author tool (not part of the solver view). Runs each mutant over the oracle and checks expected failures.
# Run inside the task image with tests -> /tests and solution -> /solution mounted.
D=$(dirname "$0"); rc=0
# Pristine copies of the three editable files: some mutants edit deploy.sh, which solve.sh does not rewrite.
cp /app/deploy.sh /tmp/deploy.sh.orig; cp /app/gen_acl.py /tmp/gen_acl.py.orig; cp /app/mosquitto.conf /tmp/mosquitto.conf.orig
restore() { cp /tmp/deploy.sh.orig /app/deploy.sh; cp /tmp/gen_acl.py.orig /app/gen_acl.py; cp /tmp/mosquitto.conf.orig /app/mosquitto.conf; }
while read -r line; do
  case "$line" in \#*|"") continue;; esac
  m=${line%%:*}; exp=${line#*: }
  pkill mosquitto 2>/dev/null; sleep 1
  restore
  bash /solution/solve.sh >/dev/null 2>&1 || { echo "solve.sh failed before mutant $m"; rc=1; continue; }
  python3 "$D/mutants/apply.py" "$m" || { rc=1; continue; }
  out=$(pytest /tests/test_isolation.py -q -rf -p no:cacheprovider 2>&1)
  for t in $exp; do
    echo "$out" | grep -q "FAILED.*$t" || { echo "MUTANT $m NOT CAUGHT by $t"; rc=1; }
  done
  echo "mutant $m: failed tests = $(echo "$out" | grep -c '^FAILED')"
done < "$D/mutants/expected_failures.txt"
# Sanity: the oracle itself must pass all tests after the mutants.
pkill mosquitto 2>/dev/null; sleep 1; restore
bash /solution/solve.sh >/dev/null 2>&1
if pytest /tests/test_isolation.py -q -p no:cacheprovider >/dev/null 2>&1; then echo "oracle: all tests pass"; else echo "ORACLE FAILS"; rc=1; fi
pkill mosquitto 2>/dev/null
exit $rc
