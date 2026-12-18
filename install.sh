#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ ${EUID} -eq 0 ]] || { echo 'Ejecute el instalador como root.' >&2; exit 1; }
for cmd in python3 systemctl flock install; do command -v "$cmd" >/dev/null || { echo "Falta $cmd" >&2; exit 1; }; done
DB_CLIENT=$(command -v mariadb || command -v mysql || true)
[[ -n "$DB_CLIENT" ]] || { echo 'Instale el cliente MariaDB o MySQL.' >&2; exit 1; }
SOURCE_DIR=$(cd -- "$(dirname -- "$0")" && pwd)
install -d -m 700 /opt/wp-admin-monitor /etc/wp-admin-monitor /var/lib/wp-admin-monitor
install -m 700 "$SOURCE_DIR/wp_admin_monitor.py" /opt/wp-admin-monitor/wp_admin_monitor.py
if [[ -f /opt/wp-admin-monitor/config.json && ! -f /etc/wp-admin-monitor/smtp.conf ]] || [[ ! -f /opt/wp-admin-monitor/config.json && -f /etc/wp-admin-monitor/smtp.conf ]]; then
  echo 'Configuración incompleta. Revise los archivos existentes antes de continuar.' >&2
  exit 1
fi
if [[ ! -f /opt/wp-admin-monitor/config.json || ! -f /etc/wp-admin-monitor/smtp.conf ]]; then
  echo 'Configuración inicial del monitor'
  read -r -p 'Directorio de WordPress [/var/www/vhosts]: ' WP_ROOT
  WP_ROOT=${WP_ROOT:-/var/www/vhosts}
  [[ -d "$WP_ROOT" ]] || { echo 'El directorio no existe.' >&2; exit 1; }
  read -r -p 'Correos de destino separados por comas: ' ALERT_EMAIL
  read -r -p 'Servidor SMTP: ' SMTP_HOST
  read -r -p 'Puerto SMTP [587]: ' SMTP_PORT
  SMTP_PORT=${SMTP_PORT:-587}
  read -r -p 'Usuario SMTP: ' SMTP_USER
  read -r -s -p 'Contraseña SMTP: ' SMTP_PASSWORD; echo
  read -r -p 'Correo remitente: ' SMTP_FROM
  [[ -n "$ALERT_EMAIL" && -n "$SMTP_HOST" && -n "$SMTP_USER" && -n "$SMTP_PASSWORD" && -n "$SMTP_FROM" && "$SMTP_PORT" =~ ^[0-9]+$ ]] || { echo 'Faltan datos SMTP válidos.' >&2; exit 1; }
  export WP_ROOT ALERT_EMAIL SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASSWORD SMTP_FROM DB_CLIENT
  python3 - <<'PY'
import json, os
e = os.environ
cfg = dict(email_to=e['ALERT_EMAIL'], vhosts_root=e['WP_ROOT'], state_file='/var/lib/wp-admin-monitor/state.json', log_file='/var/log/wp-admin-monitor.log', db_client=e['DB_CLIENT'], scan_timeout_seconds=20, sleep_between_sites_seconds=0.1, failure_alert_after=2, monitor_password_hash=False)
with open('/opt/wp-admin-monitor/config.json', 'w') as f: json.dump(cfg, f, indent=2)
values = dict(SMTP_HOST=e['SMTP_HOST'], SMTP_PORT=e['SMTP_PORT'], SMTP_USER=e['SMTP_USER'], SMTP_PASSWORD=e['SMTP_PASSWORD'], SMTP_FROM=e['SMTP_FROM'], SMTP_TO=e['ALERT_EMAIL'], SMTP_SSL='true' if e['SMTP_PORT']=='465' else 'false', SMTP_STARTTLS='false' if e['SMTP_PORT']=='465' else 'true')
if any('\n' in v or '\r' in v for v in values.values()): raise ValueError('Valores SMTP inválidos')
with open('/etc/wp-admin-monitor/smtp.conf', 'w') as f:
    for k,v in values.items(): f.write(f'{k}={v}\n')
PY
  unset SMTP_PASSWORD
else
  echo 'Se conserva la configuración existente.'
fi
if [[ ! -s /etc/wp-admin-monitor/server-ip ]]; then
  read -r -p 'IP del servidor para los avisos: ' SERVER_IP
  python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1]))' "$SERVER_IP" > /etc/wp-admin-monitor/server-ip
fi
install -m 644 "$SOURCE_DIR/wp-admin-monitor.service" /etc/systemd/system/wp-admin-monitor.service
install -m 644 "$SOURCE_DIR/wp-admin-monitor.timer" /etc/systemd/system/wp-admin-monitor.timer
systemctl daemon-reload
if [[ ! -f /var/lib/wp-admin-monitor/state.json ]]; then
  /usr/bin/flock -n /run/wp-admin-monitor.lock /usr/bin/python3 /opt/wp-admin-monitor/wp_admin_monitor.py baseline
fi
systemctl enable --now wp-admin-monitor.timer
if [[ ${1:-} == --files ]]; then
  install -d -m 700 /opt/file-security-monitor /var/lib/file-security-monitor
  install -m 700 "$SOURCE_DIR/monitor.py" "$SOURCE_DIR/mailer.py" /opt/file-security-monitor/
  install -m 644 "$SOURCE_DIR/file-security-monitor.service" "$SOURCE_DIR/file-security-monitor.timer" /etc/systemd/system/
  systemctl daemon-reload
  systemctl start file-security-monitor.service
  systemctl enable --now file-security-monitor.timer
fi
systemctl list-timers --all wp-admin-monitor.timer --no-pager
echo 'Instalado. Compruebe el estado y envíe una prueba según el README.'
