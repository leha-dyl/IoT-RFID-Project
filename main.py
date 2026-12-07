import sqlite3
import time
import logging
import RPi.GPIO as GPIO
 
from mfrc522 import SimpleMFRC522
from datetime import datetime
from contextlib import contextmanager
 
 
# ==========================================
# RFID ACCESS CONTROL SYSTEM
# Raspberry Pi 4 + RC522
# ==========================================
 
DATABASE = "rfid_access.db"
 
# GPIO configuration
RELAY_PIN = 18
 
# Set True if your relay activates with LOW
RELAY_ACTIVE_LOW = True
 
DOOR_OPEN_TIME = 5
SCAN_COOLDOWN = 3
 
reader = None
 
 
# ==========================================
# LOGGING CONFIGURATION
# ==========================================
 
logging.basicConfig(
    filename="rfid_system.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
 
 
# ==========================================
# GPIO SETUP
# ==========================================
 
def setup_gpio():
 
    GPIO.setwarnings(False)
    GPIO.setmode(GPIO.BCM)
 
    GPIO.setup(
        RELAY_PIN,
        GPIO.OUT,
        initial=GPIO.HIGH if RELAY_ACTIVE_LOW else GPIO.LOW
    )
 
 
def set_door_relay(open_door):
 
    if RELAY_ACTIVE_LOW:
        GPIO.output(
            RELAY_PIN,
            GPIO.LOW if open_door else GPIO.HIGH
        )
    else:
        GPIO.output(
            RELAY_PIN,
            GPIO.HIGH if open_door else GPIO.LOW
        )
 
 
def unlock_door():
 
    print("\nDOOR UNLOCKED")
 
    set_door_relay(True)
 
    try:
        time.sleep(DOOR_OPEN_TIME)
 
    finally:
        set_door_relay(False)
 
    print("DOOR LOCKED")
 
 
# ==========================================
# DATABASE CONNECTION
# ==========================================
 
@contextmanager
def database_connection():
 
    conn = sqlite3.connect(DATABASE, timeout=10)
 
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
        conn.commit()
 
    except Exception:
        conn.rollback()
        raise
 
    finally:
        conn.close()
 
 
# ==========================================
# DATABASE SETUP
# ==========================================
 
def setup_database():
 
    with database_connection() as conn:
 
        cursor = conn.cursor()
 
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                card_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
        """)
 
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                card_id TEXT NOT NULL,
                name TEXT,
                access_time TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('GRANTED', 'DENIED'))
            )
        """)
 
    logging.info("Database initialized")
 
 
# ==========================================
# REGISTER RFID CARD
# ==========================================
 
def scan_and_register():
 
    print("\nPlace new RFID card on reader...")
 
    try:
 
        card_id, text = reader.read()
        card_id = str(card_id)
 
        print("Card detected:", card_id)
 
        name = input("Enter user's name: ").strip()
 
        if not name:
            print("Name cannot be empty.")
            return
 
        registered_at = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
 
        with database_connection() as conn:
 
            conn.execute("""
                INSERT INTO users
                (card_id, name, registered_at)
                VALUES (?, ?, ?)
            """, (card_id, name, registered_at))
 
        print("\nCARD REGISTERED SUCCESSFULLY")
        print("User:", name)
        print("Card ID:", card_id)
 
        logging.info(
            "Card registered: %s - %s",
            card_id, name
        )
 
    except sqlite3.IntegrityError:
 
        print("\nThis card is already registered.")
 
    except Exception as error:
 
        print("Registration error:", error)
        logging.exception("Registration failed")
 
 
# ==========================================
# CHECK RFID CARD
# ==========================================
 
def check_card(card_id):
 
    with database_connection() as conn:
 
        cursor = conn.execute("""
            SELECT name
            FROM users
            WHERE card_id = ?
        """, (str(card_id),))
 
        result = cursor.fetchone()
 
    return result[0] if result else None
 
 
# ==========================================
# RECORD ACCESS LOG
# ==========================================
 
def log_access(card_id, name, status):
 
    access_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )
 
    with database_connection() as conn:
 
        conn.execute("""
            INSERT INTO access_logs
            (card_id, name, access_time, status)
            VALUES (?, ?, ?, ?)
        """, (
            str(card_id),
            name,
            access_time,
            status
        ))
 
    logging.info(
        "Access %s - Card: %s - User: %s",
        status, card_id, name or "Unknown"
    )
 
 
# ==========================================
# PROCESS RFID CARD
# ==========================================
 
def process_card(card_id):
 
    print("\n==========================")
    print("RFID CARD DETECTED")
    print("Card ID:", card_id)
    print("==========================")
 
    user = check_card(card_id)
 
    if user:
 
        print("\nACCESS GRANTED")
        print("Welcome,", user)
 
        log_access(card_id, user, "GRANTED")
 
        # Unlock the door
        unlock_door()
 
    else:
 
        print("\nACCESS DENIED")
        print("Unauthorised card")
 
        log_access(card_id, None, "DENIED")
 
 
# ==========================================
# SCAN RFID CARDS
# ==========================================
 
def scan_rfid():
 
    print("\nRFID SYSTEM ACTIVE")
    print("Present your card.")
    print("Press CTRL+C to return to the menu.")
 
    last_card = None
    last_scan_time = 0
 
    while True:
 
        try:
 
            card_id, text = reader.read()
 
            current_time = time.monotonic()
 
            # Prevent repeated scans
            if (
                card_id == last_card
                and current_time - last_scan_time < SCAN_COOLDOWN
            ):
                continue
 
            last_card = card_id
            last_scan_time = current_time
 
            process_card(card_id)
 
        except KeyboardInterrupt:
 
            print("\nReturning to main menu.")
            break
 
        except Exception as error:
 
            print("Scanning error:", error)
 
            logging.exception("RFID scanning error")
 
            time.sleep(1)
 
 
# ==========================================
# VIEW ACCESS LOGS
# ==========================================
 
def view_logs():
 
    with database_connection() as conn:
 
        cursor = conn.execute("""
            SELECT
                card_id,
                name,
                access_time,
                status
            FROM access_logs
            ORDER BY id DESC
        """)
 
        logs = cursor.fetchall()
 
    print("\n============== ACCESS LOGS ==============")
 
    if not logs:
 
        print("No access records found.")
 
    for log in logs:
 
        print("-----------------------------------------")
        print("Card ID :", log[0])
        print("Name    :", log[1] or "Unknown")
        print("Time    :", log[2])
        print("Status  :", log[3])
 
    print("=========================================")
 
 
# ==========================================
# VIEW REGISTERED USERS
# ==========================================
 
def view_users():
 
    with database_connection() as conn:
 
        cursor = conn.execute("""
            SELECT card_id, name, registered_at
            FROM users
            ORDER BY name
        """)
 
        users = cursor.fetchall()
 
    print("\n========== REGISTERED USERS ==========")
 
    if not users:
        print("No registered users.")
 
    for user in users:
 
        print("-------------------------------------")
        print("Card ID :", user[0])
        print("Name    :", user[1])
        print("Added   :", user[2])
 
    print("=====================================")
 
 
# ==========================================
# DELETE RFID CARD
# ==========================================
 
def delete_card():
 
    card_id = input(
        "\nEnter RFID Card ID to delete: "
    ).strip()
 
    if not card_id:
        print("Invalid card ID.")
        return
 
    with database_connection() as conn:
 
        cursor = conn.execute("""
            DELETE FROM users
            WHERE card_id = ?
        """, (card_id,))
 
        deleted = cursor.rowcount
 
    if deleted:
        print("Card successfully deleted.")
        logging.info("Card deleted: %s", card_id)
 
    else:
        print("Card not found.")
 
 
# ==========================================
# MAIN MENU
# ==========================================
 
def main():
 
    global reader
 
    reader = SimpleMFRC522()
 
    setup_gpio()
    setup_database()
 
    while True:
 
        print("\n================================")
        print("       RFID ACCESS CONTROL")
        print("================================")
        print("1. Scan RFID cards")
        print("2. Register new RFID card")
        print("3. View access logs")
        print("4. View registered users")
        print("5. Delete RFID card")
        print("6. Exit")
        print("================================")
 
        choice = input("Select option: ").strip()
 
        if choice == "1":
 
            scan_rfid()
 
        elif choice == "2":
 
            scan_and_register()
 
        elif choice == "3":
 
            view_logs()
 
        elif choice == "4":
 
            view_users()
 
        elif choice == "5":
 
            delete_card()
 
        elif choice == "6":
 
            print("\nExiting RFID system.")
            break
 
        else:
 
            print("\nInvalid selection.")
 
 
# ==========================================
# START PROGRAM
# ==========================================
 
if __name__ == "__main__":
 
    try:
 
        main()
 
    except KeyboardInterrupt:
 
        print("\nRFID system stopped.")
 
    except Exception as error:
 
        print("System error:", error)
        logging.exception("Fatal system error")
 
    finally:
 
        try:
            set_door_relay(False)
        except Exception:
            pass
 
        GPIO.cleanup()
 
        print("GPIO resources cleaned up.")
