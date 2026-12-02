#!/usr/bin/env bash
# SentinelNet End-to-End Verification Script
# Starts/checks the stack, runs simulate_attacks.sh, asserts alerts in Elasticsearch,
# verifies Responder auto-blocking and firewall enforcement, and tests unblock flow.

set -euo pipefail

if [ -f .env ]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

VICTIM_IP="${VICTIM_IP:-172.28.0.20}"
ATTACKER_IP="${ATTACKER_IP:-172.28.0.30}"
ES_URL="http://127.0.0.1:${ES_PORT:-9200}"
KIBANA_URL="http://127.0.0.1:${KIBANA_PORT:-5601}"
RESPONDER_URL="http://127.0.0.1:${RESPONDER_PORT:-8000}"
if python3 -c "import sys" >/dev/null 2>&1; then
    PY_BIN="python3"
else
    PY_BIN="python"
fi

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

echo "=== 1. Checking Docker Compose services ==="
if ! docker compose ps --status running | grep -q "sentinelnet-responder"; then
    echo "Services not running yet; starting with docker compose up -d --build..."
    docker compose up -d --build
fi

echo "Waiting for core health endpoints..."
for i in $(seq 1 40); do
    if curl -sf "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=2s" >/dev/null 2>&1 \
        && curl -sf "${RESPONDER_URL}/health" >/dev/null 2>&1 \
        && curl -sf "${KIBANA_URL}/api/status" | grep -q '"level":"available"' 2>/dev/null; then
        break
    fi
    sleep 3
done

curl -sf "${ES_URL}/_cluster/health" >/dev/null || fail "Elasticsearch is not healthy"
curl -sf "${RESPONDER_URL}/health" >/dev/null || fail "Responder API is not healthy"
curl -sf "${KIBANA_URL}/api/saved_objects/dashboard/sentinelnet-overview" >/dev/null || fail "Kibana dashboard not provisioned"
pass "Elasticsearch, Kibana dashboard, and Responder API are healthy"

echo ""
echo "=== 2. Resetting attacker block state & checking baseline connectivity ==="
curl -sf -X POST "${RESPONDER_URL}/unblock/${ATTACKER_IP}" >/dev/null || true
sleep 1
docker compose exec -T attacker curl -sf --max-time 5 "http://${VICTIM_IP}/login.php" >/dev/null \
    || fail "Attacker cannot reach victim before test"
pass "Baseline connectivity confirmed (${ATTACKER_IP} -> ${VICTIM_IP}:80)"

echo ""
echo "=== 3. Running attack simulation ==="
bash ./simulate_attacks.sh

echo ""
echo "=== 4. Verifying alerts in Elasticsearch ==="
ES_ALERTS=0
for i in $(seq 1 15); do
    ES_RESP=$(curl -sf "${ES_URL}/sentinelnet-*/_search" -H "Content-Type: application/json" \
        -d '{"size":0,"query":{"term":{"event_type":"alert"}}}' || echo '{"hits":{"total":{"value":0}}}')
    ES_ALERTS=$(echo "$ES_RESP" | "$PY_BIN" -c "import sys,json; print(json.load(sys.stdin).get('hits',{}).get('total',{}).get('value',0))" 2>/dev/null || echo 0)
    if [ "$ES_ALERTS" -gt 0 ]; then
        break
    fi
    sleep 3
done

echo "Elasticsearch alert count: ${ES_ALERTS}"
[ "$ES_ALERTS" -gt 0 ] || fail "No Suricata alerts found in Elasticsearch index sentinelnet-*"
pass "Suricata alerts ingested into Elasticsearch (${ES_ALERTS} alerts)"

echo ""
echo "=== 5. Verifying Responder alerts & auto-block ==="
RESP_ALERTS=$(curl -sf "${RESPONDER_URL}/alerts?limit=50")
ALERT_COUNT=$(echo "$RESP_ALERTS" | "$PY_BIN" -c "import sys,json; print(len(json.load(sys.stdin)))")
[ "$ALERT_COUNT" -gt 0 ] || fail "Responder /alerts returned 0 alerts"
pass "Responder buffered ${ALERT_COUNT} alerts"

BLOCKED_JSON=""
IS_BLOCKED=0
for i in $(seq 1 10); do
    BLOCKED_JSON=$(curl -sf "${RESPONDER_URL}/blocked")
    if echo "$BLOCKED_JSON" | grep -q "\"${ATTACKER_IP}\""; then
        IS_BLOCKED=1
        break
    fi
    sleep 2
done

[ "$IS_BLOCKED" -eq 1 ] || fail "Attacker IP ${ATTACKER_IP} was NOT blocked! /blocked response: ${BLOCKED_JSON}"
pass "Responder auto-blocked attacker IP ${ATTACKER_IP}"

echo ""
echo "=== 6. Verifying iptables enforcement on victim ==="
if docker compose exec -T attacker curl -sf --max-time 3 "http://${VICTIM_IP}/login.php" >/dev/null 2>&1; then
    fail "Attacker ${ATTACKER_IP} can still reach ${VICTIM_IP}:80 despite being in /blocked!"
fi
pass "Firewall enforcement verified: traffic from ${ATTACKER_IP} to ${VICTIM_IP} is dropped"

echo ""
echo "=== 7. Verifying manual unblock restores connectivity ==="
curl -sf -X POST "${RESPONDER_URL}/unblock/${ATTACKER_IP}" >/dev/null
sleep 1
docker compose exec -T attacker curl -sf --max-time 5 "http://${VICTIM_IP}/login.php" >/dev/null \
    || fail "Attacker connectivity was not restored after POST /unblock/${ATTACKER_IP}"
pass "Manual unblock verified (${ATTACKER_IP} connectivity restored)"

echo ""
echo "========================================================================"
echo " ALL SENTINELNET VERIFICATION CHECKS PASSED!"
echo " - Elasticsearch alerts : ${ES_ALERTS}"
echo " - Responder alerts     : ${ALERT_COUNT}"
echo " - Auto-block & drop    : Verified for ${ATTACKER_IP}"
echo " - Kibana Dashboard     : ${KIBANA_URL}/app/dashboards#/view/sentinelnet-overview"
echo "========================================================================"
