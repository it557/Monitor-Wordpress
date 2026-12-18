#!/usr/bin/env python3
import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import smtplib
import ssl
from email.message import EmailMessage
CONFIG_PATH = "/opt/wp-admin-monitor/config.json"
SMTP_CONFIG_PATH = "/etc/wp-admin-monitor/smtp.conf"


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


CFG = load_config()
EMAIL_TO = CFG["email_to"]
VHOSTS_ROOT = Path(CFG["vhosts_root"])
STATE_FILE = Path(CFG["state_file"])
LOG_FILE = Path(CFG["log_file"])
DB_CLIENT = CFG["db_client"]
SCAN_TIMEOUT = int(CFG.get("scan_timeout_seconds", 20))
SLEEP_BETWEEN = float(CFG.get("sleep_between_sites_seconds", 0.10))
FAILURE_ALERT_AFTER = int(CFG.get("failure_alert_after", 2))
MONITOR_PASSWORD_HASH = bool(CFG.get("monitor_password_hash", False))
HOSTNAME = socket.gethostname()
VERSION = "3.0.0"


def now_local():
    return dt.datetime.now().astimezone()


def log(msg):
    stamp = now_local().strftime("%Y-%m-%d %H:%M:%S%z")
    line = f"{stamp} {msg}"
    print(line)
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def load_state():
    if not STATE_FILE.exists():
        return {"version": VERSION, "sites": {}, "last_scan": None, "last_summary": {}}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("invalid state")
        data.setdefault("sites", {})
        data.setdefault("last_summary", {})
        return data
    except Exception as e:
        raise RuntimeError(f"No se puede leer el estado: {e}")


def save_state(state):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="state.", suffix=".json", dir=str(STATE_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, STATE_FILE)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def discover_wordpress():
    found = []
    seen = set()
    skip_parts = {"wp-content", "wp-admin", "wp-includes", ".wp-toolkit", ".trash", ".git", "node_modules"}

    for root, dirs, files in os.walk(VHOSTS_ROOT):
        parts = set(Path(root).parts)
        dirs[:] = [d for d in dirs if d not in skip_parts]
        if "wp-settings.php" not in files:
            continue
        base = Path(root)
        if not (base / "wp-load.php").is_file():
            continue
        if not (base / "wp-includes" / "version.php").is_file():
            continue
        if not (base / "wp-admin").is_dir():
            continue
        key = str(base.resolve())
        if key not in seen:
            seen.add(key)
            found.append(base)
    return sorted(found, key=lambda p: str(p))


def find_wp_config(root):
    direct = root / "wp-config.php"
    if direct.is_file():
        return direct
    parent = root.parent / "wp-config.php"
    if parent.is_file():
        return parent
    return None


def decode_php_quoted(raw, quote):
    if quote == "'":
        return raw.replace("\\\\", "\\").replace("\\'", "'")
    out = ""
    i = 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            mapping = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$"}
            if nxt in mapping:
                out += mapping[nxt]
                i += 2
                continue
        out += raw[i]
        i += 1
    return out


def extract_php_define(text, name):
    pat = re.compile(
        r"define\s*\(\s*(['\"])" + re.escape(name) + r"\1\s*,\s*(['\"])(.*?)\2\s*\)\s*;",
        re.IGNORECASE | re.DOTALL,
    )
    m = pat.search(text)
    if not m:
        return None
    return decode_php_quoted(m.group(3), m.group(2))


def extract_table_prefix(text):
    pat = re.compile(r"\$table_prefix\s*=\s*(['\"])(.*?)\1\s*;", re.DOTALL)
    m = pat.search(text)
    if not m:
        return None
    return decode_php_quoted(m.group(2), m.group(1))


def parse_wp_config(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    cfg = {
        "db_name": extract_php_define(text, "DB_NAME"),
        "db_user": extract_php_define(text, "DB_USER"),
        "db_password": extract_php_define(text, "DB_PASSWORD"),
        "db_host": extract_php_define(text, "DB_HOST") or "localhost",
        "table_prefix": extract_table_prefix(text),
    }
    missing = [k for k, v in cfg.items() if v is None]
    if missing:
        raise ValueError("wp-config.php usa una configuracion no literal o faltan: " + ", ".join(missing))
    if not re.fullmatch(r"[A-Za-z0-9_]+", cfg["table_prefix"]):
        raise ValueError("table_prefix contiene caracteres no admitidos por el monitor")
    return cfg


def parse_db_host(value):
    host = value.strip()
    result = {"host": host, "port": None, "socket": None}

    if host.startswith("[") and "]" in host:
        end = host.index("]")
        core = host[1:end]
        rest = host[end + 1:]
        result["host"] = core
        if rest.startswith(":") and rest[1:].isdigit():
            result["port"] = int(rest[1:])
        return result

    if host.startswith("localhost:"):
        suffix = host.split(":", 1)[1]
        result["host"] = "localhost"
        if suffix.startswith("/"):
            result["socket"] = suffix
        elif suffix.isdigit():
            result["port"] = int(suffix)
        return result

    if host.count(":") == 1:
        left, right = host.rsplit(":", 1)
        if right.isdigit():
            result["host"] = left
            result["port"] = int(right)
    return result


def make_client_file(db):
    h = parse_db_host(db["db_host"])
    fd, path = tempfile.mkstemp(prefix="wp-admin-monitor.", suffix=".cnf")
    os.close(fd)
    os.chmod(path, 0o600)

    def esc(v):
        return str(v).replace("\\", "\\\\").replace('"', '\\"')

    lines = ["[client]", f'user="{esc(db["db_user"])}"', f'password="{esc(db["db_password"])}"']
    if h["socket"]:
        lines.append(f'socket="{esc(h["socket"])}"')
        lines.append("protocol=socket")
    else:
        lines.append(f'host="{esc(h["host"])}"')
        if h["port"]:
            lines.append(f"port={h['port']}")
            lines.append("protocol=tcp")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path


def run_sql(db, sql):
    cnf = make_client_file(db)
    try:
        cmd = [
            DB_CLIENT,
            f"--defaults-extra-file={cnf}",
            "--batch",
            "--raw",
            "--skip-column-names",
            "--connect-timeout=5",
            db["db_name"],
            "-e",
            sql,
        ]
        proc = subprocess.run(
            cmd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=SCAN_TIMEOUT,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip().replace("\n", " ")[:500]
            raise RuntimeError(f"DB error ({proc.returncode}): {err}")
        return proc.stdout
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"consulta DB supera {SCAN_TIMEOUT}s")
    finally:
        try:
            os.unlink(cnf)
        except FileNotFoundError:
            pass


def sql_literal(value):
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def decode_hex(value):
    if value == "" or value.upper() == "NULL":
        return ""
    try:
        return bytes.fromhex(value).decode("utf-8", errors="replace")
    except Exception:
        return ""


def get_admins(db):
    p = db["table_prefix"]
    cap_key = p + "capabilities"
    sql = f"""
START TRANSACTION READ ONLY;
SELECT u.ID, HEX(u.user_login), HEX(u.user_email), HEX(u.user_pass)
FROM `{p}users` AS u
INNER JOIN `{p}usermeta` AS um
        ON um.user_id = u.ID
WHERE (um.meta_key = {sql_literal(cap_key)} OR um.meta_key REGEXP {sql_literal('^' + p + '[0-9]+_capabilities$')})
  AND um.meta_value LIKE '%\\\"administrator\\\";b:1%'
ORDER BY u.ID;
COMMIT;
"""
    out = run_sql(db, sql)
    admins = {}
    for raw in out.splitlines():
        cols = raw.split("\t")
        if len(cols) != 4:
            continue
        uid, h_login, h_email, h_pass = cols
        if not uid.isdigit():
            continue
        admins[uid] = {
            "id": int(uid),
            "login": decode_hex(h_login),
            "email": decode_hex(h_email),
            "pass_hash": decode_hex(h_pass) if MONITOR_PASSWORD_HASH else "",
        }
    return admins


def get_super_admins(db):
    p = db["table_prefix"]
    check_sql = f"SHOW TABLES LIKE {sql_literal(p + 'sitemeta')};"
    try:
        exists = run_sql(db, check_sql).strip()
    except Exception:
        return []
    if not exists:
        return []
    sql = f"""
START TRANSACTION READ ONLY;
SELECT HEX(meta_value) FROM `{p}sitemeta` WHERE meta_key='site_admins' LIMIT 1;
COMMIT;
"""
    try:
        raw = run_sql(db, sql).strip().splitlines()
    except Exception:
        return []
    if not raw:
        return []
    serialized = decode_hex(raw[0])
    names = re.findall(r's:\d+:"(.*?)";', serialized)
    return sorted(set(names))


def site_label(root):
    try:
        rel = root.relative_to(VHOSTS_ROOT)
        if rel.parts:
            return rel.parts[0]
    except Exception:
        pass
    return str(root)


def site_key(root):
    return str(root.resolve())


def get_installed_plugins(root):
    folder = root / "wp-content" / "plugins"
    if not folder.exists():
        return []
    if not folder.is_dir():
        raise RuntimeError(f"Directorio de plugins no valido: {folder}")
    candidates = []
    for entry in folder.iterdir():
        if entry.is_file() and entry.suffix.lower() == ".php":
            candidates.append(entry)
        elif entry.is_dir():
            candidates.extend(p for p in entry.iterdir() if p.is_file() and p.suffix.lower() == ".php")
    plugins = []
    for path in candidates:
        with path.open("rb") as f:
            header = f.read(8192).decode("utf-8", errors="replace")
        if re.search(r"(?im)^[ \t]*(?:<\?php|/\*|\*|//|#|@)?[ \t]*Plugin Name[ \t]*:", header):
            plugins.append(path.relative_to(folder).as_posix())
    return sorted(plugins)


def scan_one(root):
    cfg_path = find_wp_config(root)
    if not cfg_path:
        raise RuntimeError("wp-config.php no encontrado en root ni directorio padre")
    db = parse_wp_config(cfg_path)
    admins = get_admins(db)
    super_admins = get_super_admins(db)
    return {
        "path": str(root),
        "label": site_label(root),
        "db_host": db["db_host"],
        "db_name_fingerprint": hashlib.sha256(db["db_name"].encode()).hexdigest()[:12],
        "table_prefix": db["table_prefix"],
        "admins": admins,
        "super_admins": super_admins,
        "plugins": get_installed_plugins(root),
        "last_ok": now_local().isoformat(),
        "consecutive_failures": 0,
        "last_error": None,
    }


def diff_site(old, new):
    events = []
    old_admins = old.get("admins", {}) if old else {}
    new_admins = new.get("admins", {})

    for uid, cur in new_admins.items():
        prev = old_admins.get(uid)
        if prev is None:
            events.append({
                "severity": "CRITICA",
                "type": "NUEVO ADMINISTRADOR",
                "user": cur,
            })
            continue
        if prev.get("login") != cur.get("login"):
            events.append({"severity": "CRITICA", "type": "LOGIN DE ADMIN MODIFICADO", "user": cur, "before": prev.get("login"), "after": cur.get("login")})
        if prev.get("email") != cur.get("email"):
            events.append({"severity": "CRITICA", "type": "EMAIL DE ADMIN MODIFICADO", "user": cur, "before": prev.get("email"), "after": cur.get("email")})
        if MONITOR_PASSWORD_HASH and prev.get("pass_hash") != cur.get("pass_hash"):
            events.append({"severity": "CRITICA", "type": "CONTRASENA DE ADMIN MODIFICADA", "user": cur})

    for uid, prev in old_admins.items():
        if uid not in new_admins:
            events.append({
                "severity": "CRITICA",
                "type": "ADMINISTRADOR ELIMINADO O DEGRADADO",
                "user": prev,
            })

    old_super = sorted(old.get("super_admins", [])) if old else []
    new_super = sorted(new.get("super_admins", []))
    if old and old_super != new_super:
        added = sorted(set(new_super) - set(old_super))
        removed = sorted(set(old_super) - set(new_super))
        if added:
            events.append({"severity": "CRITICA", "type": "NUEVO SUPER ADMIN MULTISITE", "names": added})
        if removed:
            events.append({"severity": "ALTA", "type": "SUPER ADMIN MULTISITE ELIMINADO", "names": removed})
    if old is not None and "plugins" in old:
        for plugin in sorted(set(new.get("plugins", [])) - set(old["plugins"])):
            events.append({"severity": "ALTA", "type": "NUEVO PLUGIN INSTALADO", "plugin": plugin})
    return events


def load_smtp_config():
    values = {}
    with open(SMTP_CONFIG_PATH, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            values[key] = value

    required = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "SMTP_TO")
    missing = [key for key in required if not values.get(key)]
    if missing:
        raise RuntimeError("Faltan campos SMTP: " + ", ".join(missing))
    return values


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
    cfg = load_smtp_config()
    host = cfg["SMTP_HOST"]
    port = int(cfg["SMTP_PORT"])
    user = cfg["SMTP_USER"]
    password = cfg["SMTP_PASSWORD"]
    sender = cfg["SMTP_FROM"]
    recipients = [value.strip() for value in (cfg.get("SMTP_TO") or EMAIL_TO).split(",") if value.strip()]
    if not recipients:
        raise ValueError("No hay destinatarios SMTP")

    msg = EmailMessage()
    msg["From"] = f"WordPress Security Monitor <{sender}>"
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(server_header(body), charset="utf-8")

    timeout = 20
    use_ssl = cfg.get("SMTP_SSL", "").strip().lower() in ("1", "yes", "true", "on") or port == 465
    use_starttls = cfg.get("SMTP_STARTTLS", "").strip().lower() in ("1", "yes", "true", "on")
    context = ssl.create_default_context()

    if use_ssl:
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
            smtp.login(user, password)
            if smtp.send_message(msg, from_addr=sender, to_addrs=recipients):
                raise RuntimeError("SMTP rechazó algún destinatario")
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            if use_starttls:
                smtp.starttls(context=context)
                smtp.ehlo()
            smtp.login(user, password)
            if smtp.send_message(msg, from_addr=sender, to_addrs=recipients):
                raise RuntimeError("SMTP rechazó algún destinatario")


def build_report(events, scan_failures, total_sites, ok_sites):
    lines = [
        "WORDPRESS ADMIN SECURITY MONITOR",
        "",
        f"Servidor: {HOSTNAME}",
        f"Fecha: {now_local().strftime('%Y-%m-%d %H:%M:%S %Z')}",
        f"WordPress detectados: {total_sites}",
        f"Escaneados correctamente: {ok_sites}",
        f"Cambios de administradores: {sum(1 for ev in events if 'plugin' not in ev)}",
        f"Plugins nuevos: {sum(1 for ev in events if 'plugin' in ev)}",
        "",
    ]
    n = 0
    for ev in events:
        n += 1
        lines.extend([
            "=" * 72,
            f"EVENTO {n}",
            "=" * 72,
            f"Severidad: {ev['severity']}",
            f"Tipo: {ev['type']}",
            f"Sitio: {ev['site_label']}",
            f"Ruta: {ev['site_path']}",
        ])
        user = ev.get("user")
        if user:
            lines.extend([
                f"ID: {user.get('id', '')}",
                f"Usuario: {user.get('login', '')}",
                f"Email: {user.get('email', '')}",
            ])
        if "before" in ev or "after" in ev:
            lines.append(f"Antes: {ev.get('before', '')}")
            lines.append(f"Despues: {ev.get('after', '')}")
        if ev.get("names"):
            lines.append("Usuarios: " + ", ".join(ev["names"]))
        if ev.get("plugin"):
            lines.append("Plugin: " + ev["plugin"])
        lines.append("")

    if scan_failures:
        lines.extend(["=" * 72, "PROBLEMAS DE MONITORIZACION", "=" * 72])
        for item in scan_failures:
            lines.append(f"Sitio: {item['site_label']}")
            lines.append(f"Ruta: {item['site_path']}")
            lines.append(f"Fallos consecutivos: {item['count']}")
            lines.append(f"Error: {item['error']}")
            lines.append("")

    lines.extend([
        "El monitor es de solo lectura. No elimina ni modifica usuarios.",
        "Revisa inmediatamente cualquier cambio que no reconozcas.",
    ])
    return "\n".join(lines)


def do_scan(baseline=False):
    state = load_state()
    old_sites = state.get("sites", {})
    new_sites = dict(old_sites)
    roots = discover_wordpress()
    total = len(roots)
    ok = 0
    total_admins = 0
    events = []
    alert_failures = []
    scanned_keys = set()

    log(f"Inicio de escaneo. WordPress detectados: {total}")

    for idx, root in enumerate(roots, 1):
        key = site_key(root)
        scanned_keys.add(key)
        old = old_sites.get(key)
        try:
            cur = scan_one(root)
            ok += 1
            total_admins += len(cur.get("admins", {}))
            if old is None or not old.get("last_ok"):
                new_sites[key] = cur
                log(f"[{idx}/{total}] {cur['label']} OK - {len(cur['admins'])} admin(s) - nueva linea base")
            else:
                site_events = diff_site(old, cur)
                for ev in site_events:
                    ev["site_label"] = cur["label"]
                    ev["site_path"] = cur["path"]
                    events.append(ev)
                new_sites[key] = cur
                log(f"[{idx}/{total}] {cur['label']} OK - {len(cur['admins'])} admin(s) - cambios {len(site_events)}")
        except Exception as e:
            prev = dict(old or {})
            count = int(prev.get("consecutive_failures", 0)) + 1
            prev.update({
                "path": str(root),
                "label": site_label(root),
                "consecutive_failures": count,
                "last_error": str(e),
                "last_failure": now_local().isoformat(),
            })
            new_sites[key] = prev
            log(f"[{idx}/{total}] {site_label(root)} ERROR #{count}: {e}")
            if count == FAILURE_ALERT_AFTER:
                alert_failures.append({
                    "site_label": site_label(root),
                    "site_path": str(root),
                    "count": count,
                    "error": str(e),
                })
        time.sleep(SLEEP_BETWEEN)


    summary = {
        "detected": total,
        "ok": ok,
        "admins": total_admins,
        "events": len(events),
        "scan_alerts": len(alert_failures),
        "timestamp": now_local().isoformat(),
    }

    new_state = {
        "version": VERSION,
        "sites": new_sites,
        "last_scan": summary["timestamp"],
        "last_summary": summary,
    }

    first_run = not STATE_FILE.exists() or not old_sites
    if baseline or first_run:
        save_state(new_state)
        log(f"Linea base guardada. Sitios OK: {ok}/{total}; administradores: {total_admins}. No se envia correo.")
        return 0

    if events or alert_failures:
        subject = f"[ALERTA WordPress] {len(events)} cambio(s) de seguridad en {HOSTNAME}"
        if not events and alert_failures:
            subject = f"[ALERTA WordPress] {len(alert_failures)} sitio(s) sin monitorizar en {HOSTNAME}"
        body = build_report(events, alert_failures, total, ok)
        try:
            send_email(subject, body)
        except Exception as e:
            log(f"ERROR enviando alerta: {e}. Se conserva el estado anterior para reintentar.")
            return 2
        save_state(new_state)
        log(f"Alerta enviada a {EMAIL_TO}. Cambios: {len(events)}; problemas de monitorizacion: {len(alert_failures)}")
    else:
        save_state(new_state)
        log(f"Sin cambios. Sitios OK: {ok}/{total}; administradores: {total_admins}. No se envia correo.")
    return 0


def show_status():
    try:
        st = load_state()
    except Exception as e:
        print(f"Estado no disponible: {e}")
        return 1
    s = st.get("last_summary", {})
    print("=" * 56)
    print(" WORDPRESS ADMIN SECURITY MONITOR")
    print("=" * 56)
    print(f"Version:              {VERSION}")
    print(f"Servidor:             {HOSTNAME}")
    print(f"Destinatario:         {EMAIL_TO}")
    print(f"Ultimo escaneo:       {st.get('last_scan') or 'Nunca'}")
    print(f"WP detectados:        {s.get('detected', '-')}")
    print(f"WP escaneados OK:     {s.get('ok', '-')}")
    print(f"Administradores:      {s.get('admins', '-')}")
    print(f"Cambios ultimo scan:  {s.get('events', '-')}")
    print(f"Alertas de scan:      {s.get('scan_alerts', '-')}")
    print(f"Estado guardado en:   {STATE_FILE}")
    print(f"Log:                  {LOG_FILE}")
    return 0


def test_email():
    body = (
        "Prueba del monitor de administradores WordPress.\n\n"
        f"Servidor: {HOSTNAME}\n"
        f"Fecha: {now_local().isoformat()}\n\n"
        "Si recibes este correo, el envio de alertas funciona."
    )
    send_email(f"[TEST] WP Admin Monitor - {HOSTNAME}", body)
    print(f"Correo de prueba enviado a {EMAIL_TO}")
    return 0


def show_log():
    if not LOG_FILE.exists():
        print("Todavia no existe log.")
        return 0
    try:
        out = subprocess.run(["tail", "-n", "100", str(LOG_FILE)], check=False)
        return out.returncode
    except Exception:
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
            print("".join(f.readlines()[-100:]), end="")
        return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["scan", "baseline", "status", "test-email", "log"])
    args = ap.parse_args()
    if args.command == "scan":
        return do_scan(False)
    if args.command == "baseline":
        return do_scan(True)
    if args.command == "status":
        return show_status()
    if args.command == "test-email":
        return test_email()
    if args.command == "log":
        return show_log()
    return 1


if __name__ == "__main__":
    sys.exit(main())
