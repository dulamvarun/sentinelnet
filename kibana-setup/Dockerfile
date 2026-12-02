FROM alpine:3.20

RUN apk add --no-cache curl jq bash

WORKDIR /setup
COPY index-template.json ingest-pipeline.json dashboard.ndjson setup.sh ./
RUN chmod +x /setup/setup.sh

ENTRYPOINT ["/setup/setup.sh"]
