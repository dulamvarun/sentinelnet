<?php
# DVWA Configuration for SentinelNet Lab (values populated from env at container startup)
$DBMS = 'MySQL';

$_DVWA = array();
$_DVWA[ 'db_server' ]   = getenv('DVWA_DB_HOST') ?: '127.0.0.1';
$_DVWA[ 'db_database' ] = getenv('DVWA_DB_NAME') ?: 'dvwa';
$_DVWA[ 'db_user' ]     = getenv('DVWA_DB_USER') ?: 'dvwa';
$_DVWA[ 'db_password' ] = getenv('DVWA_DB_PASS') ?: 'dvwa_lab_pass_change_me';
$_DVWA[ 'db_port' ]     = '3306';

$_DVWA[ 'recaptcha_public_key' ]  = '';
$_DVWA[ 'recaptcha_private_key' ] = '';

# Lab default security level set to low for SQLi/XSS demonstration
$_DVWA[ 'default_security_level' ] = 'low';
$_DVWA[ 'default_locale' ] = 'en';
$_DVWA[ 'disable_authentication' ] = false;
$_DVWA[ 'SQLI_DB' ] = 'MySQL';

define('MYSQL', 'mysql');
define('SQLITE', 'sqlite');
?>
