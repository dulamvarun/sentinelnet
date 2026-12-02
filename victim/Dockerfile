FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    nginx \
    php-fpm \
    php-mysqli \
    php-gd \
    mariadb-server \
    openssh-server \
    curl \
    ca-certificates \
    tar \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Download and extract DVWA 2.5 into /var/www/html
RUN rm -rf /var/www/html/* \
    && curl -fsSL https://github.com/digininja/DVWA/archive/refs/tags/2.5.tar.gz -o /tmp/dvwa.tar.gz \
    && tar -xzf /tmp/dvwa.tar.gz -C /var/www/html --strip-components=1 \
    && rm -f /tmp/dvwa.tar.gz \
    && chown -R www-data:www-data /var/www/html \
    && chmod -R 755 /var/www/html \
    && chmod 777 /var/www/html/hackable/uploads /var/www/html/config

# Configure PHP-FPM to listen on 127.0.0.1:9000 and enable allow_url_include for DVWA
RUN find /etc/php -name "www.conf" -exec sed -i 's|^listen = .*|listen = 127.0.0.1:9000|' {} + \
    && find /etc/php -name "php.ini" -exec sed -i 's|^allow_url_include = .*|allow_url_include = On|' {} + \
    && find /etc/php -name "php.ini" -exec sed -i 's|^allow_url_fopen = .*|allow_url_fopen = On|' {} +

# Configure OpenSSH server
RUN mkdir -p /var/run/sshd \
    && sed -i 's/^#PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config

COPY nginx.conf /etc/nginx/sites-available/default
COPY dvwa-config.inc.php /var/www/html/config/config.inc.php
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 22

ENTRYPOINT ["/entrypoint.sh"]
