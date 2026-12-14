"""V9 audit chain and encrypted SQLite snapshots (Python 3.9+; Linux)."""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from rfid_security_v7 import DB_PATH, Security, open_secure, read_key, key_path

ZERO = '0' * 64
MAGIC = b'RFID-V9-BACKUP\x00'
MAX_BYTES = 64 * 1024 * 1024
FIELDS = 'log_id,card_id,name,result,timestamp,denial_reason'

class IntegrityError(sqlite3.DatabaseError):
    pass

def directory(path):
    return key_path(path).parent

def checkpoint_path(path):
    return directory(path) / 'audit_v9.checkpoint'

def derive(path, purpose):
    return hmac.new(read_key(path), b'RFID-V9:' + purpose, hashlib.sha256).digest()

def canonical(value):
    return json.dumps(value, ensure_ascii=True, separators=(',', ':'), sort_keys=True).encode('utf-8')

def mac(key, value):
    return hmac.new(key, canonical(value), hashlib.sha256).hexdigest()

def sync_dir(path):
    fd = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def atomic_write(path, data, replace=True):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix='.rfid-v9-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if replace:
            os.replace(tmp, str(path))
        else:
            os.link(tmp, str(path))
        sync_dir(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

@contextmanager
def locked(path=DB_PATH):
    import fcntl
    read_key(path)  # check key and directory permissions first
    fd = os.open(str(directory(path) / 'audit_v9.lock'), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a+b') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield

def row_mac(key, row, previous):
    i, token, blob, result, stamp, reason = row
    return mac(key, ['access-v9', i, token, base64.b64encode(blob).decode('ascii'), result, stamp, reason, previous])

def columns(conn):
    return {r[1] for r in conn.execute('PRAGMA table_info(access_logs)')}

def chain_head(conn, path, validate_fields=False):
    if not {'previous_hmac', 'record_hmac'} <= columns(conn):
        raise IntegrityError('V9 audit columns missing.')
    key = derive(path, b'audit-chain')
    sec = Security(read_key(path)) if validate_fields else None
    count, last, prev = 0, 0, ZERO
    for row in conn.execute('SELECT ' + FIELDS + ',previous_hmac,record_hmac FROM access_logs ORDER BY log_id'):
        i, token, blob, result, stamp, reason, stored_prev, stored = row
        if not isinstance(blob, bytes) or not all(isinstance(v, str) for v in (token, result, stamp, reason, stored, stored_prev)):
            raise IntegrityError('Invalid audit data at log {}.'.format(i))
        expected = row_mac(key, row[:6], prev)
        if not hmac.compare_digest(stored_prev.encode('utf-8'), prev.encode('ascii')) or not hmac.compare_digest(stored.encode('utf-8'), expected.encode('ascii')):
            raise IntegrityError('Audit chain mismatch at log {}.'.format(i))
        if sec:
            sec.reveal('log', token, blob, [i, result, stamp, reason])
        prev, last, count = expected, i, count + 1
    return [count, last, prev]

def write_checkpoint(path, stable, pending=None):
    value = {'stable': stable, 'pending': pending}
    doc = {'value': value, 'mac': mac(derive(path, b'checkpoint'), value)}
    atomic_write(checkpoint_path(path), canonical(doc))

def read_checkpoint(path):
    p = checkpoint_path(path)
    if p.is_symlink() or p.stat().st_mode & 0o077:
        raise IntegrityError('Checkpoint permissions invalid.')
    try:
        doc = json.loads(p.read_text())
        value = doc['value']
        if not hmac.compare_digest(doc['mac'], mac(derive(path, b'checkpoint'), value)):
            raise IntegrityError('Checkpoint authentication failed.')
        return value
    except (KeyError, ValueError, TypeError) as exc:
        raise IntegrityError('Invalid checkpoint format.') from exc

def verify_conn(conn, path):
    """Call with audit lock held and a consistent SQLite transaction."""
    head = chain_head(conn, path)
    state = read_checkpoint(path)
    if head != state['stable'] and head != state['pending']:
        raise IntegrityError('Audit checkpoint mismatch: possible deletion or rollback.')
    if state['pending'] is not None:
        # Recover a cleanly committed or rolled-back append after interruption.
        write_checkpoint(path, head)
    return head

def initialize(path=DB_PATH):
    """One-time baseline. Existing AES-GCM records are validated before signing."""
    with locked(path):
        conn, sec = open_secure(path)
        with closing(conn), conn:
            conn.execute('BEGIN IMMEDIATE')
            existing = {'previous_hmac','record_hmac'} & columns(conn)
            cp = checkpoint_path(path)
            if existing or cp.exists():
                verify_conn(conn, path)
                return False
            check_structure(conn)
            conn.execute('ALTER TABLE access_logs ADD COLUMN previous_hmac TEXT')
            conn.execute('ALTER TABLE access_logs ADD COLUMN record_hmac TEXT')
            key = derive(path, b'audit-chain')
            prev = ZERO
            count, last = 0, 0
            for row in conn.execute('SELECT ' + FIELDS + ' FROM access_logs ORDER BY log_id').fetchall():
                i, token, blob, result, stamp, reason = row
                sec.reveal('log', token, blob, [i, result, stamp, reason])
                tag = row_mac(key, row, prev)
                conn.execute('UPDATE access_logs SET previous_hmac=?,record_hmac=? WHERE log_id=?', (prev, tag, i))
                prev, last, count = tag, i, count + 1
            # Baseline is written before commit; a crash during initial enrolment
            # fails closed if the two stores disagree rather than re-signing history.
            write_checkpoint(path, [count, last, prev])
    return True

def append_signature(conn, path, old_head, log_id):
    row = conn.execute('SELECT ' + FIELDS + ' FROM access_logs WHERE log_id=?', (log_id,)).fetchone()
    if row is None or log_id <= old_head[1]:
        raise IntegrityError('Unexpected log sequence.')
    tag = row_mac(derive(path, b'audit-chain'), row, old_head[2])
    conn.execute('UPDATE access_logs SET previous_hmac=?,record_hmac=? WHERE log_id=?', (old_head[2], tag, log_id))
    head = [old_head[0]+1, log_id, tag]
    write_checkpoint(path, old_head, head)
    return head

def check_structure(conn):
    rows = conn.execute('PRAGMA integrity_check').fetchall()
    if rows != [('ok',)]:
        raise IntegrityError('SQLite structural integrity check failed: ' + str(rows[:3]))

def verify_all(path=DB_PATH):
    with locked(path):
        conn, _ = open_secure(path)
        with closing(conn), conn:
            conn.execute('BEGIN')
            check_structure(conn)
            return verify_conn(conn, path)

def backup_directory(path=DB_PATH):
    p = directory(path) / 'backups'
    p.mkdir(mode=0o700, exist_ok=True)
    if p.is_symlink():
        raise OSError('Invalid backup directory.')
    p.chmod(0o700)
    return p

def backup_filename(path=DB_PATH):
    return backup_directory(path) / ('rfid_' + time.strftime('%Y%m%d_%H%M%S', time.gmtime()) + '_' + os.urandom(4).hex() + '.enc')

@contextmanager
def temp_database(path):
    fd, name = tempfile.mkstemp(prefix='.rfid-snapshot-', suffix='.db', dir=str(directory(path)))
    os.close(fd)
    p = Path(name)
    try:
        yield p
    finally:
        for suffix in ('','-wal','-shm','-journal'):
            q = Path(str(p)+suffix)
            if q.exists():
                q.unlink()

def validate_snapshot(filename, path):
    sec = Security(read_key(path))
    with closing(sqlite3.connect(Path(filename).resolve().as_uri()+'?mode=ro', uri=True)) as conn:
        check_structure(conn)
        marker = conn.execute('SELECT key_check FROM encryption_state WHERE id=1').fetchone()
        if not marker or not hmac.compare_digest(marker[0], sec.marker()):
            raise IntegrityError('Backup belongs to a different encryption key.')
        head = chain_head(conn, path, validate_fields=True)
        for i, token, blob, allowed in conn.execute('SELECT user_id,card_id,name,authorised FROM users'):
            sec.reveal('user', token, blob, [i, allowed])
        row = conn.execute('SELECT secret,last_counter FROM dashboard_totp WHERE id=1').fetchone()
        if row:
            from rfid_totp_v8 import unseal
            unseal(sec, row[0], row[1])
        return head

def create_backup(path=DB_PATH, destination=None):
    destination = Path(destination) if destination else backup_filename(path)
    # Refuse replacement; do not allow backups to overwrite keys or live DB.
    if destination.exists():
        raise FileExistsError('Choose a new backup filename.')
    with locked(path), temp_database(path) as tmp:
        conn, _ = open_secure(path)
        with closing(conn):
            conn.execute('BEGIN')
            check_structure(conn)
            expected = verify_conn(conn, path)
            conn.commit()
            with closing(sqlite3.connect(str(tmp))) as dest:
                conn.backup(dest)
        if validate_snapshot(tmp, path) != expected:
            raise IntegrityError('Backup snapshot does not match trusted audit head.')
        if tmp.stat().st_size > MAX_BYTES:
            raise OSError('Backup exceeds the 64 MiB prototype limit.')
        nonce = os.urandom(12)
        payload = MAGIC + nonce + AESGCM(derive(path, b'backup-aes')).encrypt(nonce, tmp.read_bytes(), MAGIC)
        # Exclusive create also works on FAT/exFAT USB media (no hard links).
        fd = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            destination.unlink()
            raise
    return destination

@contextmanager
def decrypted_backup(filename, path=DB_PATH):
    filename = Path(filename)
    if filename.stat().st_size > MAX_BYTES + len(MAGIC) + 28:
        raise IntegrityError('Backup exceeds size limit.')
    data = filename.read_bytes()
    if not data.startswith(MAGIC) or len(data) < len(MAGIC)+28:
        raise IntegrityError('Not a V9 encrypted backup.')
    start = len(MAGIC)
    try:
        raw = AESGCM(derive(path, b'backup-aes')).decrypt(data[start:start+12], data[start+12:], MAGIC)
    except InvalidTag as exc:
        raise IntegrityError('Backup authentication failed: wrong key or modified file.') from exc
    with temp_database(path) as tmp:
        tmp.write_bytes(raw)
        head = validate_snapshot(tmp, path)
        yield tmp, head

def verify_backup(filename, path=DB_PATH):
    with locked(path), decrypted_backup(filename, path) as (_, head):
        return head

def restore_backup(filename, path=DB_PATH):
    """Offline maintenance only: caller holds dashboard launcher lock, no readers."""
    path = Path(path)
    with locked(path), decrypted_backup(filename, path) as (tmp, head):
        # Preserve the database, sidecars and old checkpoint for investigation.
        import shutil
        quarantine = directory(path) / ('pre_restore_' + time.strftime('%Y%m%d_%H%M%S',time.gmtime()) + '_' + os.urandom(4).hex())
        quarantine.mkdir(mode=0o700)
        sidecars = [Path(str(path)+s) for s in ('-wal','-shm','-journal')]
        for original in [path, checkpoint_path(path)] + sidecars:
            if original.exists():
                shutil.copyfile(original, quarantine / original.name)
                (quarantine / original.name).chmod(0o600)
        # Review restored permissions before allowing any RFID access.
        with closing(sqlite3.connect(str(tmp))) as conn, conn:
            conn.execute('UPDATE security_state SET lockdown=1 WHERE id=1')
            conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', ('V9 BACKUP RESTORED - LOCKDOWN ENABLED',))
        if validate_snapshot(tmp, path) != head:
            raise IntegrityError('Restore validation failed.')
        for sidecar in sidecars:
            if sidecar.exists():
                sidecar.unlink()
        atomic_write(path, tmp.read_bytes())
        write_checkpoint(path, head)
        return quarantine, head
