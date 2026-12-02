FROM docker.elastic.co/beats/filebeat:8.15.3

USER root

COPY filebeat.yml /usr/share/filebeat/filebeat.yml
RUN chmod 644 /usr/share/filebeat/filebeat.yml && chown root:root /usr/share/filebeat/filebeat.yml
