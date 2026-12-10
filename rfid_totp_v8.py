"""Offline RFC 6238 TOTP, encrypted enrolment, shared rate limit and replay protection."""
import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from contextlib import closing
from pathlib import Path
from rfid_security_v7 import DB_PATH, open_secure

STEP = 30
MAX_FAILURES = 5
LOCK_SECONDS = 60


def init_totp(path=DB_PATH):
    conn, _ = open_secure(path)
    with closing(conn), conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS dashboard_totp (
            id INTEGER PRIMARY KEY CHECK(id=1), secret BLOB NOT NULL,
            last_counter INTEGER NOT NULL)''')


def new_secret():
    return secrets.token_bytes(20)


def setup_key(secret):
    return base64.b32encode(secret).decode('ascii').rstrip('=')


def hotp(secret, counter, digits=6):
    digest = hmac.new(secret, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    number = struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff
    return str(number % (10**digits)).zfill(digits)


def matching_counter(secret, code, now, last=-1):
    if not re.fullmatch('[0-9]{6}', code):
        return None
    current = int(now) // STEP
    if current < 1:
        return None
    # Permit one adjacent time step for limited clock drift; never reuse accepted steps.
    for counter in (current, current-1, current+1):
        if counter > last and hmac.compare_digest(hotp(secret, counter), code):
            return counter
    return None


def aad(counter):
    return ('rfid-v8:admin:totp:' + str(counter)).encode('ascii')


def seal(sec, secret, counter):
    nonce = os.urandom(12)
    return nonce + sec.aes.encrypt(nonce, secret, aad(counter))


def unseal(sec, blob, counter):
    return sec.aes.decrypt(blob[:12], blob[12:], aad(counter))


def rtc_status():
    for p in Path('/sys/class/rtc').glob('rtc*'):
        try:
            if 'ds3231' in (p / 'name').read_text().lower():
                return 'DS3231 detected (accuracy not verified)'
        except OSError:
            pass
    return 'DS3231 not detected; check time manually'


def verify(username, password, code=None, pending_secret=None, path=DB_PATH, now=None):
    """Returns (status, message). Password success alone never opens a session.
    Status: failed, enrol, code, success. Rate limit shared across both factors.
    """
    now = time.time() if now is None else now
    conn, sec = open_secure(path)
    with closing(conn), conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT username,salt,password_hash,iterations,failures,locked_until FROM dashboard_admin WHERE id=1').fetchone()
        if not row:
            raise ValueError('Administrator has not been set up.')
        user, salt, digest, rounds, failures, locked_until = row
        if locked_until > now:
            return 'failed', 'Temporarily locked. Try again in {} seconds.'.format(max(1, int(locked_until-now+0.999)))
        if locked_until:
            failures = 0
        def fail(event):
            count = failures + 1
            until = now + LOCK_SECONDS if count >= MAX_FAILURES else 0
            conn.execute('UPDATE dashboard_admin SET failures=?,locked_until=? WHERE id=1', (count, until))
            conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', (event,))
            if until:
                conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', ('LOGIN LOCKED',))
            return 'failed', ('Too many attempts. Locked for 60 seconds.' if until else 'Authentication failed. {} attempts remaining.'.format(MAX_FAILURES-count))
        match = len(password) <= 256 and hmac.compare_digest(hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, rounds), digest)
        if username != user or not match:
            return fail('LOGIN PASSWORD FAILED')
        record = conn.execute('SELECT secret,last_counter FROM dashboard_totp WHERE id=1').fetchone()
        if code is None:
            return ('code', 'Enter your authenticator code.') if record else ('enrol', 'Set up your authenticator.')
        if record:
            secret, last = unseal(sec, record[0], record[1]), record[1]
        elif pending_secret is not None and len(pending_secret) == 20:
            secret, last = pending_secret, -1
        else:
            return 'enrol', 'Authenticator enrolment required.'
        counter = matching_counter(secret, code, now, last)
        if counter is None:
            return fail('LOGIN TOTP FAILED OR REPLAYED')
        encrypted = seal(sec, secret, counter)
        if record:
            conn.execute('UPDATE dashboard_totp SET secret=?,last_counter=? WHERE id=1', (encrypted, counter))
        else:
            conn.execute('INSERT INTO dashboard_totp VALUES (1,?,?)', (encrypted,counter))
            conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', ('TOTP ENROLLED',))
        conn.execute('UPDATE dashboard_admin SET failures=0,locked_until=0 WHERE id=1')
        conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', ('LOGIN SUCCESS (PASSWORD + TOTP)',))
        return 'success', 'Authentication successful.'
