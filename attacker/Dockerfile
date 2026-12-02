FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    hydra \
    hping3 \
    curl \
    iputils-ping \
    perl \
    libnet-ssleay-perl \
    git \
    ca-certificates \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# Install Nikto from upstream repository (pinned tag 2.5.0)
RUN git clone --depth 1 --branch 2.5.0 https://github.com/sullo/nikto.git /opt/nikto \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto \
    && chmod +x /opt/nikto/program/nikto.pl

COPY wordlists/ssh_pass.txt /opt/wordlists/ssh_pass.txt
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
