#!/bin/bash
set -euo pipefail

DB_NAME="${DVWA_DB_NAME:-dvwa}"
DB_USER="${DVWA_DB_USER:-dvwa}"
DB_PASS="${DVWA_DB_PASS:-dvwa_lab_pass_change_me}"
SSH_USER="${VICTIM_SSH_USER:-victimuser}"
SSH_PASS="${VICTIM_SSH_PASS:-LabPass2026!}"

# Create lab SSH user
if ! id "$SSH_USER" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "$SSH_USER"
fi
echo "${SSH_USER}:${SSH_PASS}" | chpasswd

# Start MariaDB
mkdir -p /run/mysqld
chown mysql:mysql /run/mysqld
service mariadb start

# Create DVWA database and user
mysql -e "CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`;"
mysql -e "CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';"
mysql -e "CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';"
mysql -e "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';"
mysql -e "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';"
mysql -e "FLUSH PRIVILEGES;"

# Start PHP-FPM
PHP_FPM_BIN="$(command -v php-fpm8.2 || find /usr/sbin -name 'php-fpm*' | head -n 1)"
mkdir -p /run/php
"$PHP_FPM_BIN" -D

# Start OpenSSH
/usr/sbin/sshd

# Start Nginx in background briefly to auto-initialize DVWA database via setup.php
nginx

if ! mysql -D "$DB_NAME" -e "SHOW TABLES LIKE 'users';" | grep -q users; then
    echo "[victim] Initializing DVWA database schema via setup.php..."
    COOKIE_JAR="/tmp/dvwa_setup_cookies.txt"
    TOKEN=$(curl -s -c "$COOKIE_JAR" http://127.0.0.1/setup.php | grep -oP "name=['\"]user_token['\"] value=['\"]\K[^'\"]+" || true)
    if [ -n "$TOKEN" ]; then
        curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" -X POST \
            -d "create_db=Create+%2F+Reset+Database&user_token=${TOKEN}" \
            http://127.0.0.1/setup.php >/dev/null || true
    else
        curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" -X POST \
            -d "create_db=Create+%2F+Reset+Database" \
            http://127.0.0.1/setup.php >/dev/null || true
    fi
    rm -f "$COOKIE_JAR"
fi

echo "[victim] Services running: nginx + php-fpm + mariadb + sshd"
# Keep Nginx in foreground
nginx -s stop || true
sleep 1
exec nginx -g "daemon off;"
