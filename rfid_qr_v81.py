"""Generate an authenticator setup QR locally; never write it to disk."""
from urllib.parse import quote, urlencode
import tkinter as tk
from tkinter import ttk
from rfid_totp_v8 import setup_key

ISSUER = 'Evidence Room'


def enrolment_uri(secret, username='admin'):
    label = quote(ISSUER, safe='') + ':' + quote(username, safe='')
    params = urlencode({'secret': setup_key(secret), 'issuer': ISSUER,
                        'algorithm': 'SHA1', 'digits': '6', 'period': '30'}, quote_via=quote)
    return 'otpauth://totp/' + label + '?' + params


def qr_matrix(secret, username='admin'):
    import qrcode
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    qr.add_data(enrolment_uri(secret, username))
    qr.make(fit=True)
    return qr.get_matrix()


def show_qr(parent, secret, username='admin'):
    """Modal enrolment dialog; destroyed when dismissed or parent is destroyed."""
    matrix = qr_matrix(secret, username)
    popup = tk.Toplevel(parent)
    popup.title('Set up authenticator - private QR code')
    popup.transient(parent.winfo_toplevel())
    popup.resizable(False, False)
    body = ttk.Frame(popup, padding=14)
    body.pack(fill='both', expand=True)
    ttk.Label(body, text='Scan with your authenticator', font=('Arial', 14, 'bold')).pack()
    ttk.Label(body, text='Add a time-based account. Keep this code private.', wraplength=350).pack(pady=(5, 8))
    scale = max(4, min(6, 320 // len(matrix)))
    width = len(matrix) * scale
    canvas = tk.Canvas(body, width=width, height=width, bg='white', highlightthickness=0, bd=0)
    canvas.pack()
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            if dark:
                canvas.create_rectangle(x*scale, y*scale, (x+1)*scale, (y+1)*scale,
                                        fill='black', outline='')
    ttk.Label(body, text='After scanning, close this window and enter the six-digit code.', wraplength=350).pack(pady=8)
    ttk.Button(body, text='Done scanning', command=popup.destroy).pack(fill='x')
    popup.bind('<Escape>', lambda event: popup.destroy())
    popup.protocol('WM_DELETE_WINDOW', popup.destroy)
    popup.grab_set()
    popup.focus_set()
    return popup
