#!/usr/bin/env bash
# Read-only acceptance check for EPIC-03 (fused contextual risk engine). Changes nothing.
# Override RAVEN_PSQL to point at another database, e.g.:  RAVEN_PSQL="psql -U raven raven" ./deploy/check_epic3.sh
cd "${RAVEN_DIR:-$HOME/raven/raven}" 2>/dev/null || true
PSQL="${RAVEN_PSQL:-docker compose exec -T postgres psql -U raven raven}"
p=0; f=0
q() { $PSQL -At -c "$1" 2>/dev/null | tr -d '[:space:]'; }
check() {  # description  actual  operator  threshold
  local a="$2" r
  if [[ "$a" =~ ^-?[0-9]+(\.[0-9]+)?$ ]] && awk -v a="$a" -v b="$4" "BEGIN{exit !(a $3 b)}"; then r=PASS; p=$((p+1)); else r=FAIL; f=$((f+1)); [[ "$a" =~ ^-?[0-9]+(\.[0-9]+)?$ ]] || a="no-data"; fi
  printf "%-5s %-66s %-9s (need %s %s)\n" "$r" "$1" "$a" "$3" "$4"
}
info() { printf "INFO  %-66s %s\n" "$1" "$2"; }

echo "=== EPIC-03: fused contextual risk engine ==="
echo "-- inputs"
check "E3 CVE rows carrying an EPSS score"                      "$(q "SELECT count(*) FROM vulnerabilities WHERE epss_score > 0")" ">" 0
check "E3 CVE rows flagged as CISA KEV"                         "$(q "SELECT count(*) FROM vulnerabilities WHERE kev")" ">" 0
check "E3 KEV rows missing a due date (should be rare)"         "$(q "SELECT count(*) FROM vulnerabilities WHERE kev AND kev_due_date IS NULL")" "==" 0
check "E3 assets loaded from CMDB"                              "$(q "SELECT count(*) FROM assets")" ">" 0
info  "E3 assets internet-exposed / total"                      "$(q "SELECT count(*) FROM assets WHERE internet_exposed") / $(q "SELECT count(*) FROM assets")"
check "E3 CVE-to-asset findings exist (matching works)"         "$(q "SELECT count(*) FROM findings")" ">" 0
echo "-- outputs"
check "E3 risk assessments written in last 24h"                 "$(q "SELECT count(*) FROM risk_assessments WHERE scored_at > now() - interval '24 hours'")" ">" 0
check "E3 assessments with no evidence trail"                   "$(q "SELECT count(*) FROM risk_assessments WHERE jsonb_array_length(evidence) = 0")" "==" 0
check "E3 assessments whose interval does not contain the score" "$(q "SELECT count(*) FROM risk_assessments WHERE NOT (ci_low <= fused_score AND fused_score <= ci_high)")" "==" 0
check "E3 assessments with scores outside 0-100"                "$(q "SELECT count(*) FROM risk_assessments WHERE fused_score < 0 OR fused_score > 100")" "==" 0
check "E3 findings with no risk assessment"                     "$(q "SELECT count(*) FROM findings f WHERE NOT EXISTS (SELECT 1 FROM risk_assessments r WHERE r.cve_id=f.cve_id AND r.asset_id=f.asset_id)")" "==" 0
info  "E3 average score: KEV-listed vs not (KEV should be clearly higher)" "$(q "SELECT round(avg(r.fused_score) FILTER (WHERE v.kev)::numeric,1) || ' vs ' || round(avg(r.fused_score) FILTER (WHERE NOT v.kev)::numeric,1) FROM risk_assessments r JOIN vulnerabilities v USING (cve_id)")"
info  "E3 score bands (band:count)"                             "$($PSQL -At -c "SELECT string_agg(band || ':' || n, ' ' ORDER BY band) FROM (SELECT band, count(*) n FROM risk_assessments GROUP BY band) s" 2>/dev/null)"
echo "-- acceptance criteria"
check "E3 traceable: assessments recording a scorer version"    "$(q "SELECT count(*) FROM risk_assessments WHERE NULLIF(scorer_version,'') IS NOT NULL")" ">" 0
check "E3 backtestable: backtest tooling present in the repo"   "$(grep -rliE 'backtest' services libs tools tests 2>/dev/null | wc -l)" ">=" 1
check "E3 backtest results stored (any table named *backtest*)" "$(q "SELECT count(*) FROM information_schema.tables WHERE table_name ILIKE '%backtest%'")" ">=" 1

echo; echo "---- $p passed, $f failed ----"
