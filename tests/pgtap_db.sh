#!/bin/bash
# Runs the generated pgTAP file on real Postgres 17 + pgTAP: the leaky fixture must fail exactly the expected tests,
# and the same file must pass in full after tests/fixtures/pgtap/fix/fix.sql. Needs docker. Used by CI.
set -euo pipefail
cd "$(dirname "$0")/.."
F=tests/fixtures/pgtap
T=$(mktemp)
python3 -m patchlabs_cli pgtap "$F/leaky" -o "$T"
docker rm -f pltap-ci >/dev/null 2>&1 || true
docker run -d --name pltap-ci -e POSTGRES_PASSWORD=x postgres:17 >/dev/null
trap 'docker rm -f pltap-ci >/dev/null 2>&1 || true' EXIT
docker exec pltap-ci bash -c "apt-get update -qq >/dev/null && apt-get install -y -qq postgresql-17-pgtap >/dev/null"
docker restart pltap-ci >/dev/null  # apt may upgrade the server packages under the running server
for i in $(seq 30); do docker exec pltap-ci pg_isready -U postgres -q && break; sleep 1; done
sleep 2
q() { docker exec -i pltap-ci psql -U postgres -q -X -v ON_ERROR_STOP=1 "$@"; }
q -c "create database t"
q -d t < "$F/stub.sql" >/dev/null
for m in "$F"/leaky/supabase/migrations/*.sql; do q -d t < "$m" >/dev/null; done
run() { docker exec -i pltap-ci psql -U postgres -d t -X -A -t < "$T" 2>&1; }
leaky=$(run); echo "$leaky"
fails=$(grep -c '^not ok' <<<"$leaky" || true)
expect=$(grep -o 'Expect [0-9]*' "$T" | grep -o '[0-9]*')
[ "$fails" = "$expect" ] || { echo "leaky: $fails failing, expected $expect"; exit 1; }
q -d t < "$F/fix/fix.sql" >/dev/null
fixed=$(run); echo "$fixed"
! grep -q '^not ok\|ERROR' <<<"$fixed" || { echo "fixed schema still fails"; exit 1; }
grep -q '^ok' <<<"$fixed"
echo "pgtap_db: leaky $fails/$expect failing as expected, fixed all pass"
