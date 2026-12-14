import sqlite3
import time
from contextlib import closing
from pathlib import Path

from rfid_security_v7 import DB_PATH, open_secure
from rfid_integrity_v9 import locked as audit_lock, verify_conn, append_signature, write_checkpoint


def ensure_security_schema(conn):
    # Migrate existing V2 databases without deleting any historical records.
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute("""CREATE TABLE IF NOT EXISTS security_state (
            id INTEGER PRIMARY KEY CHECK(id=1),
            lockdown INTEGER NOT NULL CHECK(lockdown IN (0,1)))""")
        conn.execute('INSERT OR IGNORE INTO security_state VALUES (1,0)')
        cols = {row[1] for row in conn.execute('PRAGMA table_info(access_logs)')}
        if 'denial_reason' not in cols:
            conn.execute("ALTER TABLE access_logs ADD COLUMN denial_reason TEXT NOT NULL DEFAULT ''")


def lockdown_active(conn):
    row = conn.execute('SELECT lockdown FROM security_state WHERE id=1').fetchone()
    if row is None or row[0] not in (0,1):
        raise sqlite3.OperationalError('Missing or invalid lockdown state')
    return bool(row[0])


def open_database(path):
    conn, sec = open_secure(path)
    return conn, sec


def check_card(conn, sec, card_id, path=DB_PATH):
    uid = str(card_id)
    token = sec.token(uid)
    with audit_lock(path):
        with conn:
            conn.execute('BEGIN IMMEDIATE')
            old_head = verify_conn(conn, path)
            locked = lockdown_active(conn)
            user = conn.execute('SELECT user_id, name, authorised FROM users WHERE card_id=?', (token,)).fetchone()
            name = sec.reveal('user', token, user[1], [user[0], user[2]])[1] if user else 'Unknown user'
            allowed = not locked and bool(user and user[2] == 1)
            reason = 'LOCKDOWN' if locked else ('UNREGISTERED' if not user else ('REVOKED' if not allowed else ''))
            result = 'ACCESS GRANTED' if allowed else 'ACCESS DENIED'
            # Reserve a row ID inside this transaction; no plaintext identity is written.
            cur = conn.execute('INSERT INTO access_logs (card_id, name, result, denial_reason) VALUES (?, ?, ?, ?)', (token, b'', result, reason))
            i = cur.lastrowid
            stamp = conn.execute('SELECT timestamp FROM access_logs WHERE log_id=?', (i,)).fetchone()[0]
            _, blob = sec.seal('log', uid, name, [i, result, stamp, reason])
            conn.execute('UPDATE access_logs SET name=? WHERE log_id=?', (blob, i))
            denied = conn.execute("SELECT COUNT(*) FROM access_logs WHERE card_id=? AND result='ACCESS DENIED' AND denial_reason!='LOCKDOWN' AND timestamp >= datetime('now','-60 seconds') AND timestamp <= datetime('now')", (token,)).fetchone()[0]
            head = append_signature(conn, path, old_head, i)
        write_checkpoint(path, head)
    return name, allowed, (not allowed and not locked and denied >= 3), reason


def main():
    import tkinter as tk
    import RPi.GPIO as GPIO
    from mfrc522 import SimpleMFRC522

    conn, sec = open_database(DB_PATH)
    with closing(conn):
        window = tk.Tk()
        window.title('Evidence Room Access Control')
        window.geometry('800x400')
        status = tk.Label(window, text='Hold a card near the reader.', font=('Arial', 26))
        status.pack(pady=35)
        details = tk.Label(window, font=('Arial', 17), justify='center')
        details.pack(pady=10)
        alert = tk.Label(window, fg='red', font=('Arial', 17, 'bold'), wraplength=750)
        alert.pack(pady=15)
        last_card = None
        last_seen = 0.0
        callback_id = None
        previous_lock = None
        try:
            reader = SimpleMFRC522()

            def read_rfid():
                nonlocal last_card, last_seen, callback_id, previous_lock
                try:
                    locked = lockdown_active(conn)
                    if locked != previous_lock:
                        status.config(text='LOCKDOWN ACTIVE' if locked else 'Hold a card near the reader.', fg='red' if locked else 'black')
                        details.config(text='All credentials blocked.' if locked else '')
                        alert.config(text='')
                        previous_lock = locked
                    card_id = reader.read_id_no_block()
                    now = time.monotonic()
                    if card_id is None:
                        # Allow brief missed reads without counting a held card twice.
                        if now - last_seen >= 1.0:
                            last_card = None
                    else:
                        if card_id != last_card or now - last_seen >= 1.0:
                            name, allowed, warning, reason = check_card(conn, sec, card_id)
                            result = 'ACCESS GRANTED' if allowed else 'ACCESS DENIED'
                            status.config(text=result + (' - LOCKDOWN' if reason == 'LOCKDOWN' else ''), fg='green' if allowed else 'red')
                            details.config(text='User: {}\nCard ID: {}'.format(name, card_id))
                            alert.config(text='SECURITY ALERT: Repeated denied attempts' if warning else '')
                            print(result, flush=True)
                            last_card = card_id
                        last_seen = now
                except Exception as exc:
                    status.config(text='SYSTEM ERROR - ACCESS DENIED', fg='red')
                    details.config(text='')
                    alert.config(text='Check the terminal for details.')
                    previous_lock = None
                    print('RFID/database error:', exc, flush=True)
                    # A failed scan must not be treated as authorised.
                callback_id = window.after(250, read_rfid)

            def close_window():
                if callback_id is not None:
                    window.after_cancel(callback_id)
                window.destroy()

            window.protocol('WM_DELETE_WINDOW', close_window)
            callback_id = window.after(250, read_rfid)
            window.mainloop()
        finally:
            GPIO.cleanup()


if __name__ == '__main__':
    main()
