#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import os
import re
import sqlite3
import sys
import tempfile
import time
import json
import urllib.request
from pathlib import Path

STATE = Path(os.environ.get('WP_FILE_MONITOR_STATE', '/var/lib/file-security-monitor/state.sqlite3'))
ROOTS = os.environ.get('WP_FILE_MONITOR_ROOTS', '/var/www/vhosts:/etc/cron.d:/etc/cron.hourly:/etc/cron.daily:/etc/cron.weekly:/etc/cron.monthly:/etc/systemd/system:/usr/local/bin:/usr/local/sbin').split(':')
PROGRAM = Path(os.environ.get('FILE_MONITOR_MAILER', '/opt/file-security-monitor/mailer.py'))
SKIP = {'.git', '.svn', '.trash', 'node_modules', '.wp-toolkit', '__pycache__'}
EXEC_EXT = {'.php', '.php3', '.php4', '.php5', '.php7', '.php8', '.phtml', '.pht', '.phar', '.cgi', '.pl', '.py', '.sh'}
IMAGE_EXT = {'.jpg', '.jpeg', '.gif', '.png', '.webp', '.ico'}
CONFIG_NAMES = {'.htaccess', '.user.ini', 'php.ini', 'wp-config.php'}
UNUSUAL_PHP = {'.php3', '.php4', '.php5', '.php7', '.php8', '.phtml', '.pht', '.phar'}
SUSPECT_NAME = re.compile(r'^(?:\d{6,}|bd-[a-f0-9]{6,}|_[a-f0-9]{6,})(?:\.|$)', re.I)


def plugin_suspicious(rel, name, ext):
    parts = rel.split('/')
    if 'plugins' not in parts or 'wp-content' not in parts:
        return True
    index = parts.index('wp-content')
    if index + 1 >= len(parts) or parts[index + 1] != 'plugins':
        return True
    below = parts[index + 2:]
    return (ext in UNUSUAL_PHP or ext in {'.sh', '.cgi', '.pl', '.py'} or
            bool(SUSPECT_NAME.search(name)) or
            any(part.startswith('.') or SUSPECT_NAME.search(part) or part.lower() in {'uploads', 'cache'} for part in below))


def plugin_root(path):
    marker = '/wp-content/plugins/'
    if marker not in path:
        return None
    prefix, rest = path.split(marker, 1)
    if '/' not in rest:
        return None
    return prefix + marker + rest.split('/', 1)[0]


def plugin_version(folder):
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                if not entry.name.lower().endswith('.php') or not entry.is_file(follow_symlinks=False):
                    continue
                with open(entry.path, 'rb') as f:
                    header = f.read(8192).decode('utf-8', 'replace')
                if not re.search(r'(?im)^\s*(?:\*\s*)?Plugin Name:', header):
                    continue
                version = re.search(r'(?im)^\s*(?:\*\s*)?Version:\s*(\S+)', header)
                return version.group(1) if version else None
    except OSError:
        return None
    return None


def official_plugin_match(folder, version, path, value, cache):
    slug = os.path.basename(folder)
    if not re.fullmatch(r'[A-Za-z0-9._-]+', slug) or not re.fullmatch(r'[A-Za-z0-9._+-]+', version):
        return False
    key = (slug, version)
    if key not in cache:
        try:
            url = 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json' % key
            with urllib.request.urlopen(url, timeout=5) as response:
                raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise ValueError('Respuesta demasiado grande')
            cache[key] = json.loads(raw)['files']
        except Exception:
            cache[key] = {}
    relative = os.path.relpath(path, folder).replace(os.sep, '/')
    return cache[key].get(relative, {}).get('sha256') == value


def routine_wesecur(path, value, exceptions):
    p = Path(path)
    if p.name not in ('wesecur-auditlog.php', 'wesecur-failedlogins.php'):
        return False
    if p.parts[-4:-1] != ('wp-content', 'uploads', 'wesecur-security'):
        return False
    if not (p.parents[2] / 'plugins/wesecur-security/wesecur.php').is_file():
        return False
    audit = p.name == 'wesecur-auditlog.php'
    allowed = set(exceptions.get(str(p), []))
    h = hashlib.sha256()
    count = 0
    with p.open('rb') as f:
        header = f.read(18)
        if header != b'<?php exit(0); ?>\n':
            return False
        h.update(header)
        while True:
            line = f.readline(1048577)
            if not line:
                break
            if len(line) > 1048576 or b'<?' in line or b'?>' in line:
                return False
            h.update(line)
            try:
                entry = json.loads(line.decode('utf-8'))
            except (ValueError, RecursionError):
                key = hashlib.sha256(line).hexdigest()
                if not audit or key not in allowed:
                    return False
                allowed.remove(key)
                continue
            if not isinstance(entry, dict):
                return False
            if audit:
                if not {'type', 'time'}.issubset(entry):
                    return False
            elif count or not all(isinstance(v, dict) for v in entry.values()):
                return False
            count += 1
    return count > 0 and h.hexdigest() == value


def routine_twig(path, value, exceptions):
    p = Path(path)
    if p.parts[-7:-2] != ('sites', 'default', 'files', 'php', 'twig'):
        return False
    if not re.fullmatch(r'[a-f0-9]{13}_[\w.-]+\.html\.twig_[\w-]{25}', p.parent.name):
        return False
    if not (p.parents[6] / 'core/lib/Drupal.php').is_file():
        return False
    if p.name == '.htaccess':
        return value == '4f62c1eb3b42589fccb318763f5012794152d667d159a930a90e5081b83fe1ef'
    return bool(re.fullmatch(r'[\w-]{43}\.php', p.name) and value in exceptions.get(str(p.parent), []))


def routine_cache(path, value):
    p = Path(path)
    if not re.fullmatch(r'meta-wp-cache-[a-f0-9]{32}\.php', p.name):
        return False
    root = next((d for d in p.parents if d.parts[-3:] == ('wp-content', 'cache', 'supercache')), None)
    if root is None or not (root.parent.parent / 'plugins/wp-super-cache/wp-cache.php').is_file():
        return False
    with p.open('rb') as f:
        data = f.read(65537)
    prefix = b'<?php die(); ?>'
    if (len(data) > 65536 or not data.startswith(prefix) or b'<?' in data[len(prefix):]
            or hashlib.sha256(data).hexdigest() != value):
        return False
    try:
        meta = json.loads(data[len(prefix):].decode('utf-8'))
    except (ValueError, RecursionError):
        return False
    return (isinstance(meta, dict) and isinstance(meta.get('headers'), dict)
            and all(isinstance(v, str) and '\r' not in v and '\n' not in v
                    for v in meta['headers'].values()))


WF_HEADER = (b"<?php\nif (!defined('WFWAF_VERSION')%s) {\n\texit('Access denied');\n}\n"
             b"/*\n\tThis file is generated automatically. Any changes made will be lost.\n*/\n\n"
             b"$this->failScores['sqli'] = 100;\n$this->failScores['xss'] = 100;\n"
             b"$this->failScores['rce'] = 100;\n")
WF_TOKEN = re.compile(
    rb"'(?:[^'\\]|\\.){0,65536}'|[0-9]+|NULL|\$this|=>|,|\)|"
    rb"(?:array *|wfWAFRule(?:ComparisonSubject)?::create|"
    rb"new wfWAFRule(?:Variable|ComparisonGroup|Comparison|LogicalOperator))\(", re.S)
WF_ASSIGN = re.compile(
    rb"\$this->(?:variables\['[a-zA-Z0-9_]+'\]|(?:white|black)listedParams\['[^'\\]*'\]\[\]|"
    rb"rules\[([0-9]+)\]) = ")


def generated_rules(data):
    for extra in (b'', b" || defined('WFWAF_RULES_LOADED')"):
        header = WF_HEADER % extra
        if data.startswith(header):
            break
    else:
        return False
    pos = len(header)
    ids = set()
    while pos < len(data):
        if data[pos:pos+1] in (b' ', b'\t', b'\n'):
            pos += 1
            continue
        if data[pos:pos+2] == b'?>':
            return len(ids) >= 500 and not data[pos+2:].strip()
        match = WF_ASSIGN.match(data, pos)
        if not match:
            return False
        pos = match.end()
        key = match.group(1)
        if key:
            if key in ids or not data.startswith(b'wfWAFRule::create($this, ' + key + b',', pos):
                return False
            ids.add(key)
        depth = 0
        while pos < len(data) and data[pos] != 59:
            if data[pos] in b' \t\n':
                pos += 1
                continue
            token = WF_TOKEN.match(data, pos)
            if not token:
                return False
            pos = token.end()
            if token[0].endswith(b'('):
                depth += 1
            elif token[0] == b')':
                depth -= 1
            if depth < 0 or depth > 64:
                return False
        if depth:
            return False
        pos += 1
    return False


def routine_wordfence(path, value, verified):
    p = Path(path)
    if p.name not in {'config-livewaf.php', 'config-synced.php', 'attack-data.php', 'config-transient.php', 'rules.php'}:
        return False
    if p.parts[-3:-1] != ('wp-content', 'wflogs'):
        return False
    if not (p.parent.parent / 'plugins/wordfence/wordfence.php').is_file():
        return False
    if p.name == 'rules.php':
        if value not in verified:
            with p.open('rb') as f:
                data = f.read(2097153)
            verified[value] = (len(data) <= 2097152 and hashlib.sha256(data).hexdigest() == value
                               and generated_rules(data))
        return verified[value]
    prefix = b"<?php exit('Access denied'); __halt_compiler(); ?>\n"
    prefix += b'wfWA' if p.name == 'attack-data.php' else b'****'
    with p.open('rb') as f:
        if f.read(len(prefix)) != prefix:
            return False
        h = hashlib.sha256(prefix)
        for block in iter(lambda: f.read(65536), b''):
            h.update(block)
    return h.hexdigest() == value


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for data in iter(lambda: f.read(1024 * 1024), b''):
            h.update(data)
    return h.hexdigest()


def has_embedded_php(path):
    with open(path, 'rb') as f:
        chunk = f.read(131072)
        if f.seek(0, os.SEEK_END) > 131072:
            f.seek(max(0, f.tell() - 32768)); chunk += f.read(32768)
    token = chunk.lower().find(b'<?php')
    return token >= 0 and any(x in chunk[token:token + 16384].lower() for x in (b'eval(', b'base64_decode', b'$_post', b'shell_exec', b'file_put_contents', b'system('))


def candidates(roots, errors):
    for base in roots:
        base = os.path.abspath(base)
        if not os.path.exists(base):
            continue
        def onerror(e):
            errors.append(str(e))
        for root, dirs, files in os.walk(base, followlinks=False, onerror=onerror):
            dirs[:] = [d for d in dirs if d not in SKIP and not os.path.islink(os.path.join(root, d))]
            for name in files:
                path = os.path.join(root, name)
                if os.path.islink(path):
                    continue
                ext = Path(name).suffix.lower()
                rel = os.path.relpath(path, base).replace(os.sep, '/')
                system = os.path.basename(base) != 'vhosts'
                image = not system and ext in IMAGE_EXT and ('/uploads/' in path or '/cache/' in path)
                executable = ext in EXEC_EXT or name in CONFIG_NAMES or (system and ext in {'.service', '.timer', '.conf'})
                if system and not executable:
                    try:
                        executable = bool(os.stat(path, follow_symlinks=False).st_mode & 0o111)
                    except OSError as e:
                        errors.append(str(e)); continue
                if executable or image:
                    yield path, 'image' if image and not executable else 'file'


def scan():
    STATE.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(STATE), timeout=30)
    db.execute('CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, hash TEXT, kind TEXT NOT NULL) WITHOUT ROWID')
    db.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS plugins (path TEXT PRIMARY KEY, version TEXT NOT NULL)')
    baseline = db.execute("SELECT value FROM meta WHERE key='baseline'").fetchone() is None
    events = []; total = 0; errors = []; examined = 0; packages = {}; official_cache = {}
    verified = {}
    approvals = STATE.parent / 'verified-files.json'
    exceptions = json.loads(approvals.read_text(encoding='utf-8')) if approvals.is_file() else {}
    filtered = 0
    fd, report_tmp = tempfile.mkstemp(prefix='file-monitor-', suffix='.tmp', dir=str(STATE.parent))
    report = os.fdopen(fd, 'w', encoding='utf-8')
    try:
        db.execute('BEGIN IMMEDIATE')
        for path, kind in candidates(ROOTS, errors):
            examined += 1
            try:
                before = os.stat(path, follow_symlinks=False)
                prev = db.execute('SELECT size,mtime_ns,hash,kind FROM files WHERE path=?', (path,)).fetchone()
                unchanged_metadata = bool(prev and prev[0] == before.st_size and prev[1] == before.st_mtime_ns and prev[3] == kind)
                if unchanged_metadata and kind == 'image':
                    continue
                value = digest(path) if kind == 'file' else None
                suspicious = has_embedded_php(path) if kind == 'image' and not baseline else False
                after = os.stat(path, follow_symlinks=False)
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    errors.append('Archivo cambió durante lectura: ' + path); continue
                changed = not prev or prev[3] != kind or (kind == 'file' and prev[2] != value) or suspicious
                if unchanged_metadata and not changed:
                    continue
                folder = plugin_root(path.replace(os.sep, '/')) if kind == 'file' else None
                regular_update = False
                if folder:
                    if folder not in packages:
                        version = plugin_version(folder)
                        previous = db.execute('SELECT version FROM plugins WHERE path=?', (folder,)).fetchone()
                        packages[folder] = (version, previous[0] if previous else None)
                    version, previous = packages[folder]
                    rel = path.replace(os.sep, '/')
                    unusual = plugin_suspicious(rel, os.path.basename(path), Path(path).suffix.lower())
                    regular_update = bool(not baseline and changed and version and version != previous and not unusual and
                                          official_plugin_match(folder, version, path, value, official_cache))
                if (changed and not baseline and kind == 'file' and
                        (routine_twig(path, value, exceptions) or
                         (prev and (routine_wordfence(path, value, verified) or routine_cache(path, value)
                                    or routine_wesecur(path, value, exceptions))))):
                    filtered += 1
                elif changed and not baseline and (kind == 'file' or suspicious) and not regular_update:
                    total += 1
                    safe_path = path.replace('\r', '\\r').replace('\n', '\\n')
                    report.write(('NUEVO' if not prev else 'MODIFICADO') + ': ' + safe_path + '\n')
                    if len(events) < 100:
                        events.append(('NUEVO' if not prev else 'MODIFICADO', safe_path, 'PHP oculto en imagen' if suspicious else 'archivo ejecutable o configuración'))
                db.execute('INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)', (path, before.st_size, before.st_mtime_ns, value, kind))
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as e:
                errors.append(str(e))
        if errors:
            raise RuntimeError('No se pudo completar el escaneo: ' + '; '.join(errors[:5]))
        report.flush(); os.fsync(report.fileno()); report.close()
        if total:
            spec = importlib.util.spec_from_file_location('wp_admin_mail', str(PROGRAM))
            m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
            lines = ['FILE SECURITY MONITOR', '', 'Servidor: ' + m.HOSTNAME, 'Fecha: ' + m.now_local().isoformat(), 'Cambios detectados: ' + str(total), '']
            for action, path, detail in events:
                lines.extend([action + ': ' + path, 'Tipo: ' + detail, ''])
            if total > len(events):
                lines.append('Se muestran los primeros 100 cambios. Lista completa en ' + str(STATE.parent / 'file-monitor-last-report.txt'))
            os.replace(report_tmp, STATE.parent / 'file-monitor-last-report.txt')
            m.send_email('[ALERTA seguridad] %d cambio(s) de archivos en %s' % (total, m.HOSTNAME), '\n'.join(lines))
        for folder, (version, _) in packages.items():
            if version:
                db.execute('INSERT OR REPLACE INTO plugins VALUES (?,?)', (folder, version))
        db.execute("INSERT OR REPLACE INTO meta VALUES ('baseline',?)", (time.strftime('%Y-%m-%d %H:%M:%S%z'),))
        db.commit()
        if filtered:
            print('Cambios rutinarios filtrados:', filtered)
        print(('Linea base creada' if baseline else 'Escaneo completo') + ': %d archivos; %d cambios' % (examined, total))
    except Exception:
        db.rollback(); raise
    finally:
        if not report.closed:
            report.close()
        if os.path.exists(report_tmp):
            os.unlink(report_tmp)
        db.close()


if __name__ == '__main__':
    try:
        scan()
    except Exception as e:
        print('ERROR:', e, file=sys.stderr)
        try:
            spec = importlib.util.spec_from_file_location('file_security_mail', str(PROGRAM))
            m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
            m.send_email('[ALERTA seguridad] Fallo del monitor de archivos en ' + m.HOSTNAME, 'El escaneo de archivos no ha terminado correctamente.\n\n' + str(e)[:800])
        except Exception as send_error:
            print('ERROR enviando aviso:', send_error, file=sys.stderr)
        sys.exit(1)
