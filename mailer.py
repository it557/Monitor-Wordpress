import datetime as dt
import os
import smtplib
import socket
import ssl
from email.message import EmailMessage

HOSTNAME = socket.gethostname()
SMTP_CONFIG = os.environ.get('FILE_MONITOR_SMTP_CONFIG', '/etc/wp-admin-monitor/smtp.conf')


def now_local():
    return dt.datetime.now().astimezone()


def server_header(body):
    import ipaddress
    try:
        with open('/etc/wp-admin-monitor/server-ip', encoding='ascii') as f:
            address = str(ipaddress.ip_address(f.read(80).strip()))
    except (OSError, ValueError):
        address = 'sin configurar'
    server = 'Servidor: ' + HOSTNAME
    header = server + '\nDirección IP: ' + address
    if server in body.splitlines():
        return body.replace(server, header, 1)
    return header + '\n\n' + body


def send_email(subject, body):
    config = {}
    with open(SMTP_CONFIG, encoding='utf-8') as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            config[key.strip()] = value
    recipients = [v.strip() for v in config['SMTP_TO'].split(',') if v.strip()]
    if not recipients:
        raise ValueError('No hay destinatarios SMTP')
    msg = EmailMessage(); msg['From'] = config['SMTP_FROM']; msg['To'] = ', '.join(recipients); msg['Subject'] = subject
    msg.set_content(server_header(body), charset='utf-8')
    port = int(config['SMTP_PORT']); context = ssl.create_default_context()
    ssl_enabled = config.get('SMTP_SSL', '').lower() in ('true','yes','1','on') or port == 465
    tls = config.get('SMTP_STARTTLS', '').lower() in ('true','yes','1','on')
    conn = smtplib.SMTP_SSL(config['SMTP_HOST'], port, timeout=20, context=context) if ssl_enabled else smtplib.SMTP(config['SMTP_HOST'], port, timeout=20)
    with conn as smtp:
        smtp.ehlo()
        if tls and not ssl_enabled:
            smtp.starttls(context=context); smtp.ehlo()
        smtp.login(config['SMTP_USER'], config['SMTP_PASSWORD'])
        refused = smtp.send_message(msg, from_addr=config['SMTP_FROM'], to_addrs=recipients)
        if refused:
            raise RuntimeError('El servidor SMTP rechazó algunos destinatarios: ' + ', '.join(refused))
