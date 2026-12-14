"""V9 offline dashboard: QR enrolment, persistent emergency lockdown and inactivity logout.
Keep rfid_scanner_v9.py in the same directory. Closing V9 stops its scanner; logout does not.
Run as the same Linux user as the reader. Requires cryptography for encrypted identity fields.
"""
import csv
import subprocess
import sys
import os
import hashlib
import hmac
import secrets
import time
import re
import sqlite3
from contextlib import closing
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from rfid_scanner_v9 import ensure_security_schema, lockdown_active
from rfid_security_v7 import DB_PATH, OLD_PATH, open_secure, migrate_encrypted
from rfid_totp_v8 import init_totp, new_secret, setup_key, verify, rtc_status
from cryptography.exceptions import InvalidTag
from rfid_qr_v81 import show_qr
from rfid_integrity_v9 import (locked as audit_lock, initialize as init_integrity,
    verify_conn, verify_all, create_backup, verify_backup, backup_directory, checkpoint_path)

REFRESH_MS = 2000
SESSION_TIMEOUT_SECONDS = 300

# V2 does not store an alert flag. Reconstruct it using the same 60-second
# threshold, counting only scans that had occurred at the time of each event.
LOG_SQL = '''SELECT l.log_id, l.timestamp, l.card_id, l.name, l.result,
    CASE WHEN l.result = 'ACCESS DENIED' AND l.denial_reason != 'LOCKDOWN' AND (
        SELECT COUNT(*) FROM access_logs p
        WHERE p.card_id = l.card_id AND p.result = 'ACCESS DENIED' AND p.denial_reason != 'LOCKDOWN'
          AND p.log_id <= l.log_id
          AND p.timestamp >= datetime(l.timestamp, '-60 seconds')
          AND p.timestamp <= l.timestamp
    ) >= 3 THEN 1 ELSE 0 END AS alert, l.denial_reason
    FROM access_logs l ORDER BY l.log_id DESC'''


def connect(path=DB_PATH):
    conn, _ = open_secure(path)
    return conn


def migrate(path=DB_PATH):
    with closing(connect(path)) as conn:
        ensure_security_schema(conn)


def get_lockdown(path=DB_PATH):
    with closing(connect(path)) as conn:
        return lockdown_active(conn)


def set_lockdown(enabled, path=DB_PATH):
    with closing(connect(path)) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        if lockdown_active(conn) != bool(enabled):
            conn.execute('UPDATE security_state SET lockdown=? WHERE id=1', (int(enabled),))
            conn.execute('INSERT INTO admin_login_logs (event) VALUES (?)',
                         ('LOCKDOWN ACTIVATED' if enabled else 'LOCKDOWN LIFTED',))


def audit_admin(event, path=DB_PATH):
    with closing(connect(path)) as conn, conn:
        conn.execute('INSERT INTO admin_login_logs (event) VALUES (?)', (event,))


def snapshot(path=DB_PATH):
    conn, sec = open_secure(path)
    with audit_lock(path), closing(conn), conn:
        conn.execute('BEGIN')
        verify_conn(conn, path)
        logs = []
        for i, stamp, token, blob, result, alert, reason in conn.execute(LOG_SQL):
            uid, name = sec.reveal('log', token, blob, [i, result, stamp, reason])
            logs.append((i, stamp, uid, name, result, alert, reason))
        users = []
        for i, blob, token, allowed in conn.execute('SELECT user_id, name, card_id, authorised FROM users ORDER BY user_id'):
            uid, name = sec.reveal('user', token, blob, [i, allowed])
            users.append((i, name, uid, allowed))
    return logs, users


def register(name, card_id, path=DB_PATH):
    name, card_id = name.strip(), card_id.strip()
    if not name or not re.fullmatch(r'[0-9]{1,40}', card_id):
        raise ValueError('Enter a name and a numeric card ID.')
    conn, sec = open_secure(path)
    with closing(conn), conn:
        token = sec.token(card_id)
        cur = conn.execute('INSERT INTO users (name, card_id, authorised) VALUES (?, ?, 1)', (b'', token))
        _, blob = sec.seal('user', card_id, name, [cur.lastrowid, 1])
        conn.execute('UPDATE users SET name=? WHERE user_id=?', (blob, cur.lastrowid))
        conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', ('CARD REGISTERED - user {}'.format(cur.lastrowid),))


def set_permission(user_id, allowed, path=DB_PATH):
    conn, sec = open_secure(path)
    with closing(conn), conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT card_id, name, authorised FROM users WHERE user_id=?', (user_id,)).fetchone()
        if row is None:
            raise sqlite3.DatabaseError('User no longer exists.')
        uid, name = sec.reveal('user', row[0], row[1], [user_id, row[2]])
        _, blob = sec.seal('user', uid, name, [user_id, int(allowed)])
        conn.execute('UPDATE users SET authorised=?, name=? WHERE user_id=?', (int(allowed), blob, user_id))
        conn.execute('INSERT INTO admin_login_logs(event) VALUES (?)', (('ACCESS RESTORED' if allowed else 'ACCESS REVOKED') + ' - user {}'.format(user_id),))


def export_csv(filename, logs):
    with open(filename, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(['Log ID', 'Timestamp UTC', 'Card ID', 'User', 'Result', 'Alert (derived)', 'Denial reason'])
        for log_id, stamp, card, name, result, alert, reason in logs:
            # Avoid interpreting a malicious name as a spreadsheet formula.
            if name.lstrip().startswith(('=', '+', '-', '@')) or name.startswith(('\t', '\r', '\n')):
                name = "'" + name
            writer.writerow([log_id, stamp, card, name, result, 'YES' if alert else '', reason])


class Dashboard:
    def __init__(self, root, path=DB_PATH, username="admin"):
        self.root, self.path = root, path
        self.logs, self.users = [], []
        self.job = None
        self.session_job = None
        self.active = True
        self.last_activity = time.monotonic()
        self.activity_events = ('<KeyPress>', '<ButtonPress>', '<MouseWheel>')
        for event in self.activity_events:
            root.bind_all(event, self.activity, add='+')
        root.title('Evidence Room | Administrator Dashboard')
        root.geometry('1050x650')
        root.minsize(740, 490)
        root.configure(bg='#eef2f6')
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('Treeview', rowheight=28, font=('Arial', 10))
        style.configure('Treeview.Heading', font=('Arial', 10, 'bold'))
        style.configure('TButton', padding=6)
        header = tk.Frame(root, bg='#17283e', padx=18, pady=13)
        header.pack(fill='x')
        controls = tk.Frame(header, bg='#17283e')
        controls.pack(side='right', anchor='n')
        ttk.Button(controls, text='Log out', command=self.logout).pack(anchor='e')
        ttk.Button(controls, text='Change password', command=lambda: change_password_dialog(self.root, self.path, self.session_valid)).pack(anchor='e', pady=(5,0))
        tk.Label(controls, text='Signed in: ' + username, bg='#17283e', fg='white').pack(anchor='e', pady=(5,0))
        tk.Label(header, text='EVIDENCE ROOM', font=('Arial', 20, 'bold'), bg='#17283e', fg='white').pack(anchor='w')
        tk.Label(header, text='ADMINISTRATOR DASHBOARD  /  V9 SECURITY', font=('Arial', 10), bg='#17283e', fg='#b9cedf').pack(anchor='w')
        security = tk.Frame(root, bg='#eef2f6', padx=14, pady=5)
        security.pack(fill='x')
        self.lock_label = tk.Label(security, text='Checking lockdown...', font=('Arial',12,'bold'), bg='#eef2f6')
        self.lock_label.pack(side='left')
        self.lock_button = ttk.Button(security, text='Emergency lockdown', command=self.toggle_lockdown)
        self.lock_button.pack(side='right')
        self.countdown = tk.Label(security, text='', bg='#eef2f6', fg='#475569')
        self.countdown.pack(side='right', padx=12)
        clock_label(root)
        self.summary = tk.Frame(root, bg='#eef2f6', padx=10, pady=10)
        self.summary.pack(fill='x')
        self.metrics = []
        for label, color in [('Total scans','#253c55'), ('Granted','#147447'), ('Denied','#b42332'), ('Alert events','#b42332')]:
            tile = tk.Frame(self.summary, bg='white', padx=10, pady=7)
            tile.pack(side='left', fill='both', expand=True, padx=4)
            tk.Label(tile, text=label, bg='white', fg='#475569', font=('Arial',10)).pack(anchor='w')
            val = tk.Label(tile, text='--', bg='white', fg=color, font=('Arial',24,'bold'))
            val.pack(anchor='w')
            self.metrics.append(val)
        notebook = ttk.Notebook(root)
        notebook.pack(fill='both', expand=True, padx=14, pady=(0,6))
        audit = ttk.Frame(notebook, padding=9)
        users = ttk.Frame(notebook, padding=9)
        notebook.add(audit, text='Access audit log')
        notebook.add(users, text='Registered users')
        admin = ttk.Frame(notebook, padding=9)
        notebook.add(admin, text='Admin activity')
        self.admin_tree = self.make_table(admin, [('stamp','Time (UTC)',180),('event','Administrator event',380)])
        self.admin_events = []
        integrity = ttk.Frame(notebook, padding=14)
        notebook.add(integrity, text='Integrity & recovery')
        ttk.Label(integrity, text='Audit integrity and encrypted backups', font=('Arial',15,'bold')).pack(anchor='w')
        ttk.Label(integrity, text='HMAC-SHA256 chains all access records. An independent checkpoint detects missing records and rollback. SQLite integrity_check checks structure.', wraplength=680).pack(anchor='w', pady=8)
        self.integrity_status = tk.Label(integrity, text='Not checked yet', fg='#475569', anchor='w', justify='left', wraplength=680)
        self.integrity_status.pack(fill='x', pady=6)
        ttk.Button(integrity, text='Verify database integrity', command=self.verify_integrity).pack(anchor='w', pady=3)
        ttk.Separator(integrity).pack(fill='x', pady=10)
        ttk.Label(integrity, text='Automatic encrypted backups: at startup and every hour while this launcher is running (including while logged out).', wraplength=680).pack(anchor='w')
        ttk.Label(integrity, text='Location: ' + str(backup_directory(self.path)), wraplength=680).pack(anchor='w', pady=4)
        self.backup_status = tk.Label(integrity, text='', fg='#475569', anchor='w', justify='left', wraplength=680)
        self.backup_status.pack(fill='x')
        backup_bar = ttk.Frame(integrity)
        backup_bar.pack(fill='x', pady=5)
        ttk.Button(backup_bar, text='Create encrypted backup', command=self.save_backup).pack(side='left', padx=(0,5))
        ttk.Button(backup_bar, text='Verify backup file', command=self.check_backup).pack(side='left')
        ttk.Button(integrity, text='Restore instructions', command=self.restore_help).pack(anchor='w', pady=3)
        ttk.Label(integrity, text='For recovery, close this dashboard and scanner, then run rfid_restore_v9.py. Keep the original encryption key separately. CSV files remain readable.', wraplength=680).pack(anchor='w', pady=5)
        toolbar = ttk.Frame(audit)
        toolbar.pack(fill='x', pady=(0,8))
        ttk.Label(toolbar, text='Filter:').pack(side='left')
        self.filter = tk.StringVar(value='All attempts')
        combo = ttk.Combobox(toolbar, textvariable=self.filter, values=('All attempts','Granted','Denied','Alerts','Lockdown'), state='readonly', width=16)
        combo.pack(side='left', padx=5)
        combo.bind('<<ComboboxSelected>>', lambda _: self.show_logs())
        ttk.Button(toolbar, text='Export all CSV', command=self.save_csv).pack(side='right')
        ttk.Button(toolbar, text='Refresh', command=self.refresh).pack(side='right', padx=5)
        self.log_tree = self.make_table(audit, [('stamp','Time (UTC)',150),('card','Card ID',125),('name','User',120),('result','Result',125),('alert','Alert',100),('reason','Denial reason',110)])
        self.log_tree.tag_configure('granted', foreground='#147447')
        self.log_tree.tag_configure('denied', foreground='#b42332')
        self.log_tree.tag_configure('alert', foreground='#a61b29', background='#ffebed')
        ttk.Label(audit, text='Alerts: third or later denied scan of the same card within 60 seconds; lockdown denials excluded.', wraplength=690).pack(anchor='w', pady=(5,0))
        bar = ttk.Frame(users)
        bar.pack(fill='x', pady=(0,8))
        ttk.Button(bar, text='Register card', command=self.register_dialog).pack(side='left')
        ttk.Button(bar, text='Revoke access', command=lambda: self.change_permission(False)).pack(side='left', padx=5)
        ttk.Button(bar, text='Restore access', command=lambda: self.change_permission(True)).pack(side='left')
        self.user_tree = self.make_table(users, [('id','User ID',75),('name','Name',180),('card','Card ID',160),('status','Permission',120)])
        self.user_tree.tag_configure('active', foreground='#147447')
        self.user_tree.tag_configure('revoked', foreground='#b42332')
        ttk.Label(users, text='Select a user before revoking or restoring permissions. Changes apply on the next processed scan.', wraplength=690).pack(anchor='w', pady=(5,0))
        self.footer = tk.Label(root, text='Connecting...', bg='#eef2f6', fg='#475569', anchor='w', padx=14)
        self.footer.pack(fill='x', pady=(0,8))
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.refresh()
        self.job = root.after(REFRESH_MS, self.tick)
        self.session_tick()

    def make_table(self, parent, columns):
        frame = ttk.Frame(parent)
        frame.pack(fill='both', expand=True)
        tree = ttk.Treeview(frame, columns=[x[0] for x in columns], show='headings', selectmode='browse')
        for key, label, width in columns:
            tree.heading(key, text=label)
            tree.column(key, width=width, minwidth=65)
        scroll = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        tree.pack(side='left', fill='both', expand=True)
        return tree

    def activity(self, event=None):
        if self.active and self.session_valid():
            self.last_activity = time.monotonic()

    def session_valid(self):
        if not self.active:
            return False
        if time.monotonic() - self.last_activity >= SESSION_TIMEOUT_SECONDS:
            self.logout('SESSION TIMEOUT')
            return False
        return True

    def session_tick(self):
        self.session_job = None
        if not self.session_valid():
            return
        remaining = max(0, int(SESSION_TIMEOUT_SECONDS - (time.monotonic() - self.last_activity) + 0.999))
        self.countdown.config(text='Auto logout {:02d}:{:02d}'.format(*divmod(remaining,60)))
        self.session_job = self.root.after(500, self.session_tick)

    def toggle_lockdown(self):
        if not self.session_valid(): return
        try:
            enabled = not get_lockdown(self.path)
            question = ('Deny all RFID cards until lockdown is lifted?' if enabled else
                        'Lift lockdown and restore normal card permissions?')
            if not messagebox.askyesno('Confirm emergency lockdown', question, parent=self.root): return
            if not self.session_valid(): return
            set_lockdown(enabled, self.path)
            self.refresh()
        except (sqlite3.Error, OSError) as exc:
            if self.active:
                messagebox.showerror('Lockdown change failed', str(exc), parent=self.root)

    def refresh(self):
        if not self.active: return
        try:
            locked = get_lockdown(self.path)
            self.lock_label.config(text='LOCKDOWN ACTIVE' if locked else 'SYSTEM OPERATIONAL', fg='#b42332' if locked else '#147447')
            self.lock_button.config(text='Lift lockdown' if locked else 'Emergency lockdown', state='normal')
            with closing(connect(self.path)) as conn:
                events = conn.execute('SELECT event_id, timestamp, event FROM admin_login_logs ORDER BY event_id DESC').fetchall()
            if events != self.admin_events:
                self.admin_events = events
                self.admin_tree.delete(*self.admin_tree.get_children())
                for eid, stamp, event in events:
                    self.admin_tree.insert('', 'end', iid=str(eid), values=(stamp,event))
            logs, users = snapshot(self.path)
            if logs != self.logs:
                self.logs = logs
                self.show_logs()
            if users != self.users:
                self.users = users
                self.show_users()
            granted = sum(row[4] == 'ACCESS GRANTED' for row in logs)
            denied = sum(row[4] == 'ACCESS DENIED' for row in logs)
            for widget, value in zip(self.metrics, (len(logs), granted, denied, sum(row[5] for row in logs))):
                widget.config(text=str(value))
            self.footer.config(text='Encrypted identities | Audit chain verified | Auto-refresh: 2 seconds | UTC', fg='#147447')
            self.integrity_status.config(text='Audit chain verified ({} records). Last check: {}'.format(len(logs), time.strftime('%H:%M:%S')), fg='#147447')
        except (sqlite3.Error, OSError) as exc:
            self.logs, self.users = [], []
            self.show_logs()
            self.show_users()
            self.lock_label.config(text='SECURITY STATE UNKNOWN', fg='#b42332')
            self.lock_button.config(state='disabled')
            self.footer.config(text='Database unavailable: {}'.format(exc), fg='#b42332')
            self.integrity_status.config(text='INTEGRITY / DATABASE ERROR: {}'.format(exc), fg='#b42332')
            for widget in self.metrics: widget.config(text='--')

    def show_logs(self):
        tree = self.log_tree
        selected = tree.selection()
        position = tree.yview()[0] if tree.get_children() else 0.0
        tree.delete(*tree.get_children())
        choice = self.filter.get()
        for log_id, stamp, card, name, result, alert, reason in self.logs:
            if choice == 'Granted' and result != 'ACCESS GRANTED': continue
            if choice == 'Denied' and result != 'ACCESS DENIED': continue
            if choice == 'Alerts' and not alert: continue
            if choice == 'Lockdown' and reason != 'LOCKDOWN': continue
            tag = 'alert' if alert else ('granted' if result == 'ACCESS GRANTED' else 'denied')
            tree.insert('', 'end', iid=str(log_id), values=(stamp, card, name, result, 'REPEATED' if alert else '', reason), tags=(tag,))
        if selected and tree.exists(selected[0]): tree.selection_set(selected[0])
        tree.yview_moveto(position)

    def show_users(self):
        tree = self.user_tree
        selected = tree.selection()
        tree.delete(*tree.get_children())
        for uid, name, card, allowed in self.users:
            tree.insert('', 'end', iid=str(uid), values=(uid,name,card,'Authorised' if allowed == 1 else 'Revoked'), tags=('active' if allowed == 1 else 'revoked',))
        if selected and tree.exists(selected[0]): tree.selection_set(selected[0])

    def tick(self):
        self.job = None
        if not self.session_valid(): return
        self.refresh()
        self.job = self.root.after(REFRESH_MS, self.tick)

    def register_dialog(self):
        if not self.session_valid(): return
        popup = tk.Toplevel(self.root)
        popup.title('Register RFID card')
        popup.transient(self.root)
        popup.grab_set()
        body = ttk.Frame(popup, padding=15)
        body.pack(fill='both', expand=True)
        ttk.Label(body, text='Employee name').pack(anchor='w')
        name = ttk.Entry(body, width=36)
        name.pack(fill='x', pady=(2,10))
        ttk.Label(body, text='Card ID (from reader)').pack(anchor='w')
        card = ttk.Entry(body, width=36)
        card.pack(fill='x', pady=(2,12))
        def save():
            if not self.session_valid(): return
            try:
                register(name.get(), card.get(), self.path)
            except sqlite3.IntegrityError:
                messagebox.showerror('Already registered', 'This card ID is already registered.', parent=popup)
                return
            except (ValueError, sqlite3.Error, OSError, InvalidTag) as exc:
                messagebox.showerror('Registration failed', str(exc), parent=popup)
                return
            popup.destroy()
            self.refresh()
        ttk.Button(body, text='Authorise card', command=save).pack(fill='x')
        name.focus_set()

    def change_permission(self, allowed):
        if not self.session_valid(): return
        selected = self.user_tree.selection()
        if not selected:
            messagebox.showinfo('Select user', 'Select a registered user first.', parent=self.root)
            return
        uid = int(selected[0])
        user = next((u for u in self.users if u[0] == uid), None)
        if not user: return
        action = 'Restore' if allowed else 'Revoke'
        if not messagebox.askyesno('Confirm permission change', '{} access for {}?'.format(action, user[1]), parent=self.root): return
        try:
            if not self.session_valid(): return
            set_permission(uid, allowed, self.path)
            self.refresh()
        except (sqlite3.Error, OSError) as exc:
            messagebox.showerror('Permission change failed', str(exc), parent=self.root)

    def save_csv(self):
        if not self.session_valid(): return
        try:
            logs, _ = snapshot(self.path)
            filename = filedialog.asksaveasfilename(parent=self.root, defaultextension='.csv', filetypes=[('CSV files','*.csv')], initialfile='rfid_access_logs.csv')
            if filename and self.session_valid():
                if not messagebox.askyesno('Unencrypted export', 'CSV exports contain readable card IDs and names. Save only to a trusted location. Continue?', parent=self.root): return
                if not self.session_valid(): return
                export_csv(filename, logs)
                audit_admin('CSV EXPORT - {} records'.format(len(logs)), self.path)
                messagebox.showinfo('Export complete', 'Exported {} access records.'.format(len(logs)), parent=self.root)
        except (sqlite3.Error, OSError) as exc:
            messagebox.showerror('Export failed', str(exc), parent=self.root)

    def verify_integrity(self):
        if not self.session_valid(): return
        try:
            head = verify_all(self.path)
            self.integrity_status.config(text='SQLite structure and HMAC chain verified: {} records.'.format(head[0]), fg='#147447')
            audit_admin('V9 INTEGRITY VERIFIED', self.path)
            messagebox.showinfo('Integrity verified', 'SQLite structure and all {} access records verified.'.format(head[0]), parent=self.root)
        except (sqlite3.Error, OSError, ValueError, InvalidTag) as exc:
            self.integrity_status.config(text='INTEGRITY FAILURE: {}'.format(exc), fg='#b42332')
            try: audit_admin('V9 INTEGRITY FAILURE', self.path)
            except (sqlite3.Error, OSError): pass
            messagebox.showerror('Integrity failure', str(exc), parent=self.root)

    def save_backup(self):
        if not self.session_valid(): return
        filename = filedialog.asksaveasfilename(parent=self.root, initialdir=str(backup_directory(self.path)), initialfile='rfid_backup_' + time.strftime('%Y%m%d_%H%M%S') + '.enc', defaultextension='.enc', filetypes=[('Encrypted backups','*.enc')])
        if not filename or not self.session_valid(): return
        try:
            saved = create_backup(self.path, filename)
            audit_admin('V9 MANUAL ENCRYPTED BACKUP CREATED', self.path)
            self.backup_status.config(text='Backup saved: ' + str(saved), fg='#147447')
            messagebox.showinfo('Backup complete', str(saved), parent=self.root)
        except (sqlite3.Error, OSError, ValueError, InvalidTag) as exc:
            messagebox.showerror('Backup failed', str(exc), parent=self.root)

    def check_backup(self):
        if not self.session_valid(): return
        filename = filedialog.askopenfilename(parent=self.root, initialdir=str(backup_directory(self.path)), filetypes=[('Encrypted backups','*.enc'),('All files','*')])
        if not filename or not self.session_valid(): return
        try:
            head = verify_backup(filename, self.path)
            audit_admin('V9 BACKUP VERIFIED', self.path)
            messagebox.showinfo('Backup verified', 'AES-GCM authentication, SQLite structure and {} audit records verified.'.format(head[0]), parent=self.root)
        except (sqlite3.Error, OSError, ValueError, InvalidTag) as exc:
            messagebox.showerror('Backup verification failed', str(exc), parent=self.root)

    def restore_help(self):
        if not self.session_valid(): return
        messagebox.showinfo('Offline recovery', 'Close the dashboard and scanner. Open rfid_restore_v9.py in Geany and press F5. Select a trusted .enc backup. Recovery preserves the previous DB and activates lockdown until you review restored permissions.', parent=self.root)

    def end_session(self, event):
        self.active = False
        for job in (self.job, self.session_job):
            if job is not None:
                self.root.after_cancel(job)
        for binding in self.activity_events:
            self.root.unbind_all(binding)
        try:
            audit_admin(event, self.path)
        except (sqlite3.Error, OSError) as exc:
            print('Unable to record administrator event:', exc, flush=True)

    def logout(self, event='LOGOUT'):
        if not self.active: return
        self.end_session(event)
        # Remove the privileged UI and password/registration popups.
        for child in self.root.winfo_children():
            child.destroy()
        self.root.protocol('WM_DELETE_WINDOW', self.root.destroy)
        login = Login(self.root, self.path)
        login.message.config(text='Session expired. Sign in again.' if event == 'SESSION TIMEOUT' else 'Signed out successfully.')

    def close(self):
        if self.active:
            self.end_session('DASHBOARD CLOSED')
        self.root.destroy()


# Authentication for the dashboard only. It does not change card credentials.
ITERATIONS = 600000
MAX_FAILURES = 5
LOCK_SECONDS = 60


def password_hash(password, salt, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)


def init_auth(path=DB_PATH):
    with closing(connect(path)) as conn, conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS dashboard_admin (
            id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL,
            salt BLOB NOT NULL, password_hash BLOB NOT NULL, iterations INTEGER NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0, locked_until REAL NOT NULL DEFAULT 0)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS admin_login_logs (
            event_id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            event TEXT NOT NULL)""")
        return conn.execute('SELECT username FROM dashboard_admin WHERE id=1').fetchone()


def validate_password(password):
    if not 12 <= len(password) <= 256:
        raise ValueError('Choose a password of 12 to 256 characters.')


def create_admin(password, path=DB_PATH):
    validate_password(password)
    salt = secrets.token_bytes(32)
    digest = password_hash(password, salt)
    with closing(connect(path)) as conn, conn:
        conn.execute('INSERT INTO dashboard_admin (id, username, salt, password_hash, iterations) VALUES (1, ?, ?, ?, ?)',
                     ('admin', salt, digest, ITERATIONS))
        conn.execute('INSERT INTO admin_login_logs (event) VALUES (?)', ('ADMIN CREATED',))


def change_password(old, new, code, path=DB_PATH):
    validate_password(new)
    outcome, msg = verify('admin', old, code, path=path)
    if outcome != 'success':
        raise ValueError(msg)
    salt = secrets.token_bytes(32)
    digest = password_hash(new, salt)
    with closing(connect(path)) as conn, conn:
        conn.execute('UPDATE dashboard_admin SET salt=?, password_hash=?, iterations=? WHERE id=1', (salt, digest, ITERATIONS))
        conn.execute('INSERT INTO admin_login_logs (event) VALUES (?)', ('PASSWORD CHANGED',))


def password_visibility(parent, entries):
    visible = tk.BooleanVar(master=parent, value=False)
    def toggle():
        for entry in entries:
            entry.configure(show='' if visible.get() else '*')
    checkbox = ttk.Checkbutton(parent, text='Show passwords' if len(entries) > 1 else 'Show password',
                               variable=visible, command=toggle)
    checkbox.pack(anchor='w', pady=(0, 10))
    return checkbox


def change_password_dialog(root, path, session_valid=lambda: True):
    if not session_valid(): return
    popup = tk.Toplevel(root)
    popup.title('Change administrator password')
    popup.transient(root)
    popup.grab_set()
    body = ttk.Frame(popup, padding=20)
    body.pack(fill='both', expand=True)
    entries = []
    for label in ('Current password', 'New password (12+ characters)', 'Confirm new password'):
        ttk.Label(body, text=label).pack(anchor='w')
        entry = ttk.Entry(body, show='*', width=35)
        entry.pack(fill='x', pady=(3,10))
        entries.append(entry)
    password_visibility(body, entries)
    ttk.Label(body, text='Current authenticator code (wait for a fresh code)').pack(anchor='w')
    otp_entry = ttk.Entry(body, width=35)
    otp_entry.pack(fill='x', pady=(3,10))
    def save():
        if not session_valid(): return
        old, new, confirm = [e.get() for e in entries]
        try:
            if new != confirm:
                raise ValueError('New passwords do not match.')
            change_password(old, new, otp_entry.get().strip(), path)
        except (ValueError, sqlite3.Error, OSError, InvalidTag) as exc:
            entries[0].delete(0, 'end')
            messagebox.showerror('Password change failed', str(exc), parent=popup)
            return
        popup.destroy()
        messagebox.showinfo('Password changed', 'Your new password has been saved.', parent=root)
    ttk.Button(body, text='Save password', command=save).pack(fill='x')
    entries[0].focus_set()


def clock_label(parent):
    label = ttk.Label(parent, anchor='center', wraplength=460)
    label.pack(fill='x', pady=(3,6))
    job = [None]
    def tick():
        label.config(text=time.strftime('Pi clock: %d %b %Y %H:%M:%S %Z') + '\n' + rtc_status())
        job[0] = label.after(1000, tick)
    def stop(event):
        if job[0] is not None:
            label.after_cancel(job[0])
            job[0] = None
    label.bind('<Destroy>', stop)
    tick()
    return label


class Login:
    def __init__(self, root, path=DB_PATH):
        self.root, self.path = root, path
        self.setup = init_auth(path) is None
        init_totp(path)
        self.pending_secret = None
        self.otp = None
        root.title('Evidence Room | Administrator Authentication')
        root.geometry('560x640' if self.setup else '560x590')
        root.minsize(500, 550)
        root.configure(bg='#eef2f6')
        self.header = tk.Frame(root, bg='#17283e', padx=20, pady=20)
        self.header.pack(fill='x')
        tk.Label(self.header, text='EVIDENCE ROOM', bg='#17283e', fg='white', font=('Arial',20,'bold')).pack(anchor='w')
        tk.Label(self.header, text='ADMINISTRATOR AUTHENTICATION', bg='#17283e', fg='#b9cedf').pack(anchor='w')
        self.body = ttk.Frame(root, padding=24)
        self.body.pack(fill='both', expand=True)
        ttk.Label(self.body, text='First-time setup' if self.setup else 'Administrator login', font=('Arial',16,'bold')).pack(anchor='w', pady=(0,12))
        ttk.Label(self.body, text='Username').pack(anchor='w')
        self.username = ttk.Entry(self.body)
        self.username.insert(0, 'admin')
        if self.setup: self.username.configure(state='readonly')
        self.username.pack(fill='x', pady=(3,10))
        ttk.Label(self.body, text='Choose password (12+ characters)' if self.setup else 'Password').pack(anchor='w')
        self.password = ttk.Entry(self.body, show='*')
        self.password.pack(fill='x', pady=(3,10))
        if self.setup:
            ttk.Label(self.body, text='Confirm password').pack(anchor='w')
            self.confirm = ttk.Entry(self.body, show='*')
            self.confirm.pack(fill='x', pady=(3,10))
        password_visibility(self.body, [self.password, self.confirm] if self.setup else [self.password])
        clock_label(self.body)
        self.factor_area = ttk.Frame(self.body)
        self.factor_area.pack(fill='x')
        self.message = tk.Label(self.body, text='', fg='#b42332', wraplength=420, justify='left')
        self.message.pack(fill='x', pady=(0,5))
        self.submit_button = ttk.Button(self.body, text='Create administrator' if self.setup else 'Continue', command=self.submit)
        self.submit_button.pack(fill='x')
        root.bind('<Return>', self.submit)
        self.password.focus_set()

    def open_qr(self):
        if self.pending_secret is None:
            return
        try:
            show_qr(self.factor_area, self.pending_secret, self.username.get())
        except (ImportError, ValueError, tk.TclError, OSError):
            messagebox.showwarning('QR unavailable', 'Use the manual setup key instead. Check that the bundled qrcode folder is beside this script.', parent=self.root)

    def submit(self, event=None):
        password = self.password.get()
        try:
            if self.setup:
                if password != self.confirm.get():
                    raise ValueError('Passwords do not match.')
                create_admin(password, self.path)
                # Require a normal sign-in after initial enrolment.
                self.root.unbind('<Return>')
                self.header.destroy()
                self.body.destroy()
                Login(self.root, self.path)
                return
            outcome, msg = verify(self.username.get(), password,
                                  self.otp.get().strip() if self.otp is not None else None,
                                  self.pending_secret, self.path)
            if outcome in ('enrol', 'code'):
                if self.otp is None or outcome == 'enrol':
                    for child in self.factor_area.winfo_children():
                        child.destroy()
                    if outcome == 'enrol':
                        self.pending_secret = new_secret()
                        self.root.geometry('560x740')
                        ttk.Label(self.factor_area, text='Scan the QR code with your authenticator, or enter the setup key manually. Keep both private.', wraplength=440).pack(anchor='w')
                        key = ttk.Entry(self.factor_area)
                        key.insert(0, setup_key(self.pending_secret))
                        key.configure(state='readonly')
                        key.pack(fill='x', pady=4)
                        ttk.Button(self.factor_area, text='Show authenticator QR code', command=self.open_qr).pack(fill='x', pady=(0,5))
                    ttk.Label(self.factor_area, text='Six-digit authenticator code').pack(anchor='w')
                    self.otp = ttk.Entry(self.factor_area, show='*')
                    self.otp.pack(fill='x', pady=(3,10))
                    self.otp.focus_set()
                    self.submit_button.config(text='Verify and sign in')
                    if outcome == 'enrol':
                        self.open_qr()
                self.message.config(text=msg)
                return
            if outcome != 'success':
                self.message.config(text=msg)
                if self.otp is not None:
                    self.otp.delete(0, 'end')
                return
            self.pending_secret = None
            self.root.unbind('<Return>')
            self.header.destroy()
            self.body.destroy()
            Dashboard(self.root, self.path, username='admin')
        except (ValueError, sqlite3.Error, OSError, InvalidTag) as exc:
            self.message.config(text=str(exc))


# Start the V7 scanner in a separate interpreter. SIGTERM is
# converted into SystemExit so the scanner's existing finally: GPIO.cleanup()
# runs when the dashboard closes. The scanner has no administrator privileges.
SCANNER_BOOTSTRAP = """import runpy, signal, sys

def shutdown(signum, frame):
    raise SystemExit(0)

signal.signal(signal.SIGTERM, shutdown)
script = sys.argv[1]
sys.argv = [script]
runpy.run_path(script, run_name='__main__')
"""


def running_readers():
    """Best-effort detection of manually started readers on Raspberry Pi OS."""
    found = []
    proc = Path('/proc')
    if not proc.is_dir():
        return found
    for process in proc.iterdir():
        if not process.name.isdigit() or int(process.name) == os.getpid():
            continue
        try:
            args = (process / 'cmdline').read_bytes().split(b'\0')
            if not args or not Path(os.fsdecode(args[0])).name.startswith('python'):
                continue
            for arg in args[1:]:
                if Path(os.fsdecode(arg)).name in ('rfid_v2.py', 'rfidtest.py', 'rfid_access_v2.py', 'rfid_scanner_v6.py', 'rfid_scanner_v7.py', 'rfid_scanner_v8.py', 'rfid_scanner_v9.py'):
                    found.append(Path(os.fsdecode(arg)).name)
                    break
        except (OSError, ValueError):
            continue
    return found


class ScannerProcess:
    def __init__(self, script):
        self.script = Path(script).resolve()
        self.process = None

    def start(self):
        if not self.script.is_file():
            raise FileNotFoundError('Put rfid_scanner_v9.py in the same folder as this dashboard.')
        self.process = subprocess.Popen(
            [sys.executable, '-u', '-c', SCANNER_BOOTSTRAP, str(self.script)],
            cwd=str(self.script.parent))

    def stop(self):
        process = self.process
        if process is None or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    # Linux advisory lock prevents multiple copies of this V5 launcher.
    import fcntl
    root = tk.Tk()
    root.withdraw()
    lock = None
    scanner = ScannerProcess(Path(__file__).resolve().with_name('rfid_scanner_v9.py'))
    try:
        lock = open(Path.home() / '.rfid_dashboard_v5.lock', 'a')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            messagebox.showwarning('Already running', 'Another V5/V6/V7/V8/V8.1/V9 dashboard is already running.', parent=root)
            return
        # Do not accidentally run two programs that drive the same GPIO pins.
        if running_readers():
            messagebox.showwarning('Scanner already running',
                'Close your existing RFID reader window first, then start this dashboard again.', parent=root)
            return
        # Create a separate encrypted copy on first launch.
        if not DB_PATH.exists() and checkpoint_path(DB_PATH).exists():
            raise FileNotFoundError('V9 database missing. Use rfid_restore_v9.py to recover a verified backup.')
        migrate_encrypted(OLD_PATH, DB_PATH)
        # Validate the encrypted database before launching the scanner.
        with closing(connect(DB_PATH)):
            pass
        migrate(DB_PATH)
        init_auth(DB_PATH)
        init_totp(DB_PATH)
        try:
            init_integrity(DB_PATH)
        except (sqlite3.Error, OSError, ValueError, InvalidTag) as exc:
            messagebox.showwarning('Audit integrity problem', 'Scans will be denied until the integrity problem is resolved. You may sign in to inspect the error or close the application and restore a backup.\n' + str(exc), parent=root)
        scanner.start()
        Login(root)
        root.deiconify()

        def monitor_scanner():
            result = scanner.process.poll()
            if result is None:
                root.after(1000, monitor_scanner)
            else:
                messagebox.showwarning('RFID scanner stopped',
                    'The RFID scanner has closed (exit code {}). No new scans will be recorded. '
                    'You can still view existing logs. Close and reopen this dashboard to restart the scanner.'.format(result),
                    parent=root)
        root.after(1000, monitor_scanner)
        def automatic_backup():
            try:
                saved = create_backup(DB_PATH)
                audit_admin('V9 AUTOMATIC ENCRYPTED BACKUP CREATED', DB_PATH)
                print('Encrypted backup:', saved, flush=True)
            except (sqlite3.Error, OSError, ValueError, InvalidTag) as exc:
                print('Automatic backup failed:', exc, flush=True)
                try: audit_admin('V9 AUTOMATIC BACKUP FAILED', DB_PATH)
                except (sqlite3.Error, OSError): pass
            finally:
                root.after(3600000, automatic_backup)
        root.after(1000, automatic_backup)
        root.mainloop()
    except (sqlite3.Error, OSError) as exc:
        messagebox.showerror('Startup failed', str(exc), parent=root)
    finally:
        scanner.stop()
        if lock is not None:
            lock.close()
        try:
            root.destroy()
        except tk.TclError:
            pass


if __name__ == '__main__':
    main()
