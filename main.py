import sqlite3
import time
from contextlib import closing
from pathlib import Path

DB_PATH = Path('/home/pi/rfid.db')


def open_database(path):
    # mode=rw prevents accidentally creating an empty users database.
    conn = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=rw', uri=True)
    try:
        conn.execute('SELECT name, card_id, authorised FROM users LIMIT 0')
        conn.execute('''CREATE TABLE IF NOT EXISTS access_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            card_id TEXT NOT NULL,
            name TEXT NOT NULL,
            result TEXT NOT NULL,
            timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )''')
        conn.commit()
        return conn
    except Exception:
        conn.close()
        raise


def check_card(conn, card_id):
    uid = str(card_id)
    with conn:
        user = conn.execute(
            'SELECT name, authorised FROM users WHERE card_id = ?', (uid,)
        ).fetchone()
        name = user[0] if user else 'Unknown user'
        allowed = bool(user and user[1] == 1)
        result = 'ACCESS GRANTED' if allowed else 'ACCESS DENIED'
        conn.execute('INSERT INTO access_logs (card_id, name, result) VALUES (?, ?, ?)',
                     (uid, name, result))
        denied = conn.execute('''SELECT COUNT(*) FROM access_logs
            WHERE card_id = ? AND result = 'ACCESS DENIED'
            AND timestamp >= datetime('now', '-60 seconds')
            AND timestamp <= datetime('now')''', (uid,)).fetchone()[0]
    return name, allowed, (not allowed and denied >= 3)


def main():
    import tkinter as tk
    import RPi.GPIO as GPIO
    from mfrc522 import SimpleMFRC522

    with closing(open_database(DB_PATH)) as conn:
        window = tk.Tk()
        window.title('Evidence Room Access Control')
        window.geometry('800x400')
        status = tk.Label(window, text='Hold a card near the reader.', font=('Arial', 28))
        status.pack(pady=35)
        details = tk.Label(window, font=('Arial', 17), justify='center')
        details.pack(pady=10)
        alert = tk.Label(window, fg='red', font=('Arial', 17, 'bold'), wraplength=750)
        alert.pack(pady=15)
        last_card = None
        last_seen = 0.0
        callback_id = None
        try:
            reader = SimpleMFRC522()

            def read_rfid():
                nonlocal last_card, last_seen, callback_id
                try:
                    card_id = reader.read_id_no_block()
                    now = time.monotonic()
                    if card_id is None:
                        # Allow brief missed reads without counting a held card twice.
                        if now - last_seen >= 1.0:
                            last_card = None
                    else:
                        if card_id != last_card or now - last_seen >= 1.0:
                            name, allowed, warning = check_card(conn, card_id)
                            result = 'ACCESS GRANTED' if allowed else 'ACCESS DENIED'
                            status.config(text=result, fg='green' if allowed else 'red')
                            details.config(text='User: {}\nCard ID: {}'.format(name, card_id))
                            alert.config(text='SECURITY ALERT: Repeated denied attempts' if warning else '')
                            print('{} | {} | {}'.format(result, card_id, name), flush=True)
                            last_card = card_id
                        last_seen = now
                except Exception as exc:
                    status.config(text='SYSTEM ERROR - ACCESS DENIED', fg='red')
                    details.config(text='')
                    alert.config(text='Check the terminal for details.')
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
