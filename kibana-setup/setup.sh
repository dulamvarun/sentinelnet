#!/bin/bash
set -euo pipefail

ES_URL="${ELASTICSEARCH_URL:-http://172.28.0.10:9200}"
KIBANA_URL="${KIBANA_URL:-http://172.28.0.11:5601}"

echo "[kibana-setup] Waiting for Elasticsearch at ${ES_URL}..."
until curl -sf "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null; do
    sleep 3
done

echo "[kibana-setup] Installing Elasticsearch ingest pipeline 'sentinelnet-enrich'..."
curl -sf -X PUT "${ES_URL}/_ingest/pipeline/sentinelnet-enrich" \
    -H "Content-Type: application/json" \
    -d @/setup/ingest-pipeline.json >/dev/null

echo "[kibana-setup] Installing Elasticsearch index template 'sentinelnet-template'..."
curl -sf -X PUT "${ES_URL}/_index_template/sentinelnet-template" \
    -H "Content-Type: application/json" \
    -d @/setup/index-template.json >/dev/null

echo "[kibana-setup] Waiting for Kibana at ${KIBANA_URL}..."
until curl -sf "${KIBANA_URL}/api/status" | grep -q '"level":"available"'; do
    sleep 5
done

echo "[kibana-setup] Importing Kibana saved objects (Data View + Dashboard)..."
IMPORT_RESP=$(curl -sf -X POST "${KIBANA_URL}/api/saved_objects/_import?overwrite=true" \
    -H "kbn-xsrf: true" \
    --form file=@/setup/dashboard.ndjson)

echo "[kibana-setup] Import result: ${IMPORT_RESP}"
echo "$IMPORT_RESP" | jq -e '.success == true' >/dev/null

# Also ensure Data View exists via Kibana Data Views API (idempotent)
curl -sf -X POST "${KIBANA_URL}/api/data_views/data_view" \
    -H "kbn-xsrf: true" \
    -H "Content-Type: application/json" \
    -d '{"data_view":{"id":"sentinelnet-data-view","title":"sentinelnet-*","name":"SentinelNet Events","timeFieldName":"@timestamp"},"override":true}' >/dev/null || true

touch /tmp/provisioned
echo "[kibana-setup] Provisioning complete."
exec sleep infinity
