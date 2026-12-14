"""Local offline maintenance utility. Requires Linux access to original key.
Does not depend on dashboard login, since damaged DBs may not authenticate.
"""
import fcntl
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from pathlib import Path
from rfid_security_v7 import DB_PATH
from rfid_integrity_v9 import verify_backup, restore_backup, backup_directory
from rfid_dashboard_v9 import running_readers


def main():
    root = tk.Tk()
    root.withdraw()
    try:
        with open(Path.home() / '.rfid_dashboard_v5.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('Close the dashboard and scanner before restoring.')
            if running_readers():
                raise RuntimeError('Close all RFID scanner processes before restoring.')
            filename = filedialog.askopenfilename(parent=root, title='Select trusted encrypted V9 backup', initialdir=str(backup_directory(DB_PATH)), filetypes=[('Encrypted backups','*.enc')])
            if not filename: return
            head = verify_backup(filename, DB_PATH)
            confirm = simpledialog.askstring('Confirm database recovery', 'Backup verified: {} access records. Restoring rolls back all database state, including users, password, MFA and logs. Later events will not be in the restored database. A copy of the current files will be preserved. Lockdown will be activated. Type RESTORE to proceed:'.format(head[0]), parent=root)
            if confirm != 'RESTORE': return
            if running_readers(): raise RuntimeError('Scanner running. Recovery cancelled.')
            saved, head = restore_backup(filename, DB_PATH)
            messagebox.showinfo('Recovery completed', 'Restored {} access logs. Previous files: {}. Start V9, use the credentials valid at backup time, review permissions and lift lockdown when safe.'.format(head[0], saved), parent=root)
    except Exception as exc:
        messagebox.showerror('Recovery failed', str(exc), parent=root)
    finally:
        root.destroy()

if __name__ == '__main__':
    main()
