import sqlite3
import time
import RPi.GPIO as GPIO
from mfrc522 import SimpleMFRC522
from datetime import datetime
 
# =====================================
# RFID ACCESS CONTROL SYSTEM
# Raspberry Pi 4 + RC522
# =====================================
 
DATABASE = "rfid_access.db"
 
reader = SimpleMFRC522()
 
 
# =====================================
# DATABASE SETUP
# =====================================
 
def setup_database():
 
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
 
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            card_id TEXT PRIMARY KEY,
            name TEXT NOT NULL
        )
    """)
 
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            card_id TEXT,
            access_time TEXT,
            status TEXT
        )
    """)
 
    conn.commit()
    conn.close()
 
 
# =====================================
# REGISTER RFID CARD
# =====================================
 
def scan_and_register():
 
    print("\nPlace new RFID card on reader...")
 
    try:
        card_id, text = reader.read()
 
        print("Card detected:", card_id)
 
        name = input("Enter user's name: ").strip()
 
        if not name:
            print("Name cannot be empty.")
            return
 
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
 
        try:
            cursor.execute(
                "INSERT INTO users (card_id, name) VALUES (?, ?)",
                (str(card_id), name)
            )
 
            conn.commit()
            print("Card successfully registered!")
 
        except sqlite3.IntegrityError:
            print("Card already registered.")
 
        finally:
            conn.close()
 
    except Exception as error:
        print("Registration error:", error)
 
 
# =====================================
# CHECK RFID CARD
# =====================================
 
def check_card(card_id):
 
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
 
    cursor.execute(
        "SELECT name FROM users WHERE card_id = ?",
        (str(card_id),)
    )
 
    result = cursor.fetchone()
 
    conn.close()
 
    if result:
        return result[0]
 
    return None
 
 
# =====================================
# RECORD ACCESS LOG
# =====================================
 
def log_access(card_id, status):
 
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
 
    access_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )
 
    cursor.execute("""
        INSERT INTO access_logs
        (card_id, access_time, status)
        VALUES (?, ?, ?)
    """, (str(card_id), access_time, status))
 
    conn.commit()
    conn.close()
 
 
# =====================================
# SCAN RFID CARDS
# =====================================
 
def scan_rfid():
 
    print("\nRFID system active.")
    print("Present your card to the reader.")
 
    last_card = None
    last_scan_time = 0
 
    while True:
 
        try:
            card_id, text = reader.read()
 
            current_time = time.time()
 
            # Prevent repeated scans
            if (card_id == last_card and
                    current_time - last_scan_time < 3):
                continue
 
            last_card = card_id
            last_scan_time = current_time
 
            print("\nRFID CARD DETECTED")
            print("Card ID:", card_id)
 
            user = check_card(card_id)
 
            if user:
 
                print("-------------------------")
                print("ACCESS GRANTED")
                print("Welcome,", user)
                print("-------------------------")
 
                log_access(card_id, "GRANTED")
 
                # Add door relay control here
 
            else:
 
                print("-------------------------")
                print("ACCESS DENIED")
                print("Unauthorised card")
                print("-------------------------")
 
                log_access(card_id, "DENIED")
 
        except Exception as error:
            print("Scanning error:", error)
            time.sleep(1)
 
 
# =====================================
# VIEW ACCESS LOGS
# =====================================
 
def view_logs():
 
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
 
    cursor.execute("""
        SELECT card_id, access_time, status
        FROM access_logs
        ORDER BY id DESC
    """)
 
    logs = cursor.fetchall()
 
    print("\n--------- ACCESS LOGS ---------")
 
    for log in logs:
        print(
            "Card:", log[0],
            "| Time:", log[1],
            "| Status:", log[2]
        )
 
    print("-------------------------------")
 
    conn.close()
 
 
# =====================================
# MAIN MENU
# =====================================
 
def main():
 
    setup_database()
 
    while True:
 
        print("\n==============================")
        print("   RFID ACCESS CONTROL")
        print("==============================")
        print("1. Scan RFID cards")
        print("2. Register new RFID card")
        print("3. View access logs")
        print("4. Exit")
        print("==============================")
 
        choice = input("Select option: ").strip()
 
        if choice == "1":
 
            scan_rfid()
 
        elif choice == "2":
 
            scan_and_register()
 
        elif choice == "3":
 
            view_logs()
 
        elif choice == "4":
 
            print("Exiting RFID system.")
            break
 
        else:
 
            print("Invalid selection. Try again.")
 
 
# =====================================
# START PROGRAM
# =====================================
 
if __name__ == "__main__":
 
    try:
        main()
 
    except KeyboardInterrupt:
        print("\nRFID system stopped.")
 
    finally:
        GPIO.cleanup()