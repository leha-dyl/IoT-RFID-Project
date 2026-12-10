"""Field encryption for the V7 prototype. Requires Python cryptography (AESGCM)."""
import os
import stat
import json
import hmac
import hashlib
import sqlite3
from pathlib import Path
from contextlib import closing
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

DB_PATH = Path('/home/pi/rfid_v7.db')
OLD_PATH = Path('/home/pi/rfid.db')


def key_path(path):
    return Path(path).parent / '.rfid_v7' / 'security.key'


def read_key(path, create=False):
    p = key_path(path)
    if create:
        p.parent.mkdir(mode=0o700, exist_ok=True)
        if p.parent.is_symlink():
            raise OSError('Key directory must not be a symbolic link.')
        p.parent.chmod(0o700)
        try:
            fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as f:
                f.write(os.urandom(64))
                f.flush()
                os.fsync(f.fileno())
    if p.is_symlink() or p.parent.is_symlink():
        raise OSError('Invalid key location.')
    if p.stat().st_mode & 0o077 or p.parent.stat().st_mode & 0o077:
        raise OSError('Key permissions must be 600 and directory permissions 700.')
    key = p.read_bytes()
    if len(key) != 64:
        raise OSError('Invalid encryption key. Restore the original key; do not generate a replacement.')
    return key


class Security:
    def __init__(self, key):
        self.aes = AESGCM(key[:32])
        self.lookup_key = key[32:]

    def token(self, uid):
        return hmac.new(self.lookup_key, b'card:' + str(uid).encode('utf-8'), hashlib.sha256).hexdigest()

    def marker(self):
        return hmac.new(self.lookup_key, b'rfid-v7-key-check', hashlib.sha256).hexdigest()

    @staticmethod
    def aad(scope, token, metadata):
        return json.dumps([scope, token, metadata], separators=(',', ':')).encode('utf-8')

    def seal(self, scope, uid, name, metadata):
        token = self.token(uid)
        nonce = os.urandom(12)
        payload = json.dumps([str(uid), str(name)], ensure_ascii=False).encode('utf-8')
        return token, nonce + self.aes.encrypt(nonce, payload, self.aad(scope, token, metadata))

    def reveal(self, scope, token, blob, metadata):
        try:
            uid, name = json.loads(self.aes.decrypt(blob[:12], blob[12:], self.aad(scope, token, metadata)).decode('utf-8'))
            if not hmac.compare_digest(self.token(uid), token):
                raise ValueError('Invalid lookup token')
            return uid, name
        except (InvalidTag, ValueError, TypeError, UnicodeError) as exc:
            raise sqlite3.DatabaseError('Encrypted record failed authentication. Restore a trusted backup or investigate tampering.') from exc


def open_secure(path=DB_PATH):
    path = Path(path)
    sec = Security(read_key(path))
    conn = sqlite3.connect(path.resolve().as_uri() + '?mode=rw', uri=True, timeout=5)
    try:
        marker = conn.execute('SELECT key_check FROM encryption_state WHERE id=1').fetchone()
        if not marker or not hmac.compare_digest(marker[0], sec.marker()):
            raise sqlite3.DatabaseError('Encryption key does not match database.')
        conn.execute('PRAGMA secure_delete=ON')
        return conn, sec
    except Exception:
        conn.close()
        raise


def migrate_encrypted(source=OLD_PATH, target=DB_PATH):
    """Copy and transform in memory. Never overwrite the original or an existing V7 DB."""
    source, target = Path(source), Path(target)
    if target.exists():
        conn, _ = open_secure(target)
        conn.close()
        return False
    if not source.is_file():
        raise FileNotFoundError('Existing RFID database not found: {}'.format(source))
    sec = Security(read_key(target, create=True))
    temp = target.with_name(target.name + '.migration')
    if temp.exists():
        raise OSError('Previous migration temporary file exists. Inspect it before retrying.')
    with closing(sqlite3.connect(source.resolve().as_uri() + '?mode=ro', uri=True)) as old, closing(sqlite3.connect(':memory:')) as mem:
        old.backup(mem)
        mem.execute('PRAGMA temp_store=MEMORY')
        mem.execute('PRAGMA secure_delete=ON')
        if mem.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise sqlite3.DatabaseError('Original database failed integrity check.')
        with mem:
            mem.execute('''CREATE TABLE IF NOT EXISTS access_logs (log_id INTEGER PRIMARY KEY AUTOINCREMENT, card_id TEXT NOT NULL, name TEXT NOT NULL, result TEXT NOT NULL, timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)''')
            mem.execute('''CREATE TABLE IF NOT EXISTS security_state (id INTEGER PRIMARY KEY CHECK(id=1), lockdown INTEGER NOT NULL CHECK(lockdown IN (0,1)))''')
            mem.execute('INSERT OR IGNORE INTO security_state VALUES (1,0)')
            cols = {r[1] for r in mem.execute('PRAGMA table_info(access_logs)')}
            if 'denial_reason' not in cols:
                mem.execute("ALTER TABLE access_logs ADD COLUMN denial_reason TEXT NOT NULL DEFAULT ''")
            for i, uid, name, allowed in mem.execute('SELECT user_id, card_id, name, authorised FROM users').fetchall():
                token, blob = sec.seal('user', uid, name, [i, allowed])
                mem.execute('UPDATE users SET card_id=?, name=? WHERE user_id=?', (token, blob, i))
            for i, uid, name, result, stamp, reason in mem.execute('SELECT log_id, card_id, name, result, timestamp, denial_reason FROM access_logs').fetchall():
                token, blob = sec.seal('log', uid, name, [i, result, stamp, reason])
                mem.execute('UPDATE access_logs SET card_id=?, name=? WHERE log_id=?', (token, blob, i))
            mem.execute('CREATE TABLE encryption_state (id INTEGER PRIMARY KEY CHECK(id=1), key_check TEXT NOT NULL)')
            mem.execute('INSERT INTO encryption_state VALUES (1,?)', (sec.marker(),))
        mem.execute('VACUUM')
        fd = os.open(str(temp), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with closing(sqlite3.connect(str(temp))) as dest:
                mem.backup(dest)
                if dest.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise sqlite3.DatabaseError('Encrypted database failed integrity check.')
            # Link without overwriting any existing target. Same directory/filesystem.
            os.link(str(temp), str(target))
        finally:
            temp.unlink()
    return True
