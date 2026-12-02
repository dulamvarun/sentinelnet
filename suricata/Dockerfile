FROM jasonish/suricata:7.0.8

USER root

RUN mkdir -p /var/log/suricata /etc/suricata/rules /var/lib/suricata/rules

COPY suricata.yaml /etc/suricata/suricata.yaml
COPY rules/local.rules /etc/suricata/rules/local.rules
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Enable ET Open ruleset via suricata-update and bake rules into the image
RUN suricata-update enable-source et/open || true \
    && suricata-update --no-test \
    && suricata -T -c /etc/suricata/suricata.yaml -v

ENTRYPOINT ["/entrypoint.sh"]
