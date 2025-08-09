import sqlite3
import os
import hashlib
import secrets
import datetime
import getpass
from typing import Optional

DB_FILE = "atm.db"
def get_db_connection():
    conn = sqlite3.connect(DB_FILE, isolation_level=None)  # autocommit off if using transactions manually
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    if not os.path.exists(DB_FILE):
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
        CREATE TABLE accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            acct_number TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            pin_hash TEXT NOT NULL,
            pin_salt TEXT NOT NULL,
            balance INTEGER NOT NULL DEFAULT 0
        );
        """)
        cur.execute("""
        CREATE TABLE transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            acct_number TEXT NOT NULL,
            type TEXT NOT NULL,
            amount INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            balance_after INTEGER NOT NULL
        );
        """)
        conn.commit()
        conn.close()

def hash_pin(pin: str, salt: Optional[str]=None):
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + pin).encode('utf-8')).hexdigest()
    return salt, h

def generate_account_number() -> str:
    return str(secrets.randbelow(9_000_000_000) + 1_000_000_000)

def format_currency(paisa_int: int) -> str:
    # store paise/ cents as integer to avoid float issues; here we assume integer units
    return f"{paisa_int}"

# Account operations
def create_account(name: str, pin: str, initial_deposit: int = 0):
    acct_number = generate_account_number()
    salt, h = hash_pin(pin)
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("BEGIN")
        cur.execute(
            "INSERT INTO accounts (acct_number, name, pin_hash, pin_salt, balance) VALUES (?,?,?,?,?)",
            (acct_number, name, h, salt, initial_deposit)
        )
        cur.execute(
            "INSERT INTO transactions (acct_number, type, amount, timestamp, balance_after) VALUES (?,?,?,?,?)",
            (acct_number, "DEPOSIT", initial_deposit, datetime.datetime.utcnow().isoformat(), initial_deposit)
        )
        conn.commit()
        print(f"Account created successfully. Account number: {acct_number}")
        return acct_number
    except sqlite3.IntegrityError as e:
        conn.rollback()
        raise
    finally:
        conn.close()

def verify_login(acct_number: str, pin: str) -> bool:
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT pin_hash, pin_salt FROM accounts WHERE acct_number = ?", (acct_number,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return False
    salt = row["pin_salt"]
    _, h = hash_pin(pin, salt)
    return h == row["pin_hash"]

def get_balance(acct_number: str) -> int:
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT balance FROM accounts WHERE acct_number = ?", (acct_number,))
    row = cur.fetchone()
    conn.close()
    return row["balance"] if row else 0

def record_transaction(acct_number: str, ttype: str, amount: int, balance_after: int):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO transactions (acct_number, type, amount, timestamp, balance_after) VALUES (?,?,?,?,?)",
        (acct_number, ttype, amount, datetime.datetime.utcnow().isoformat(), balance_after)
    )
    conn.commit()
    conn.close()

def deposit(acct_number: str, amount: int):
    if amount <= 0:
        raise ValueError("Deposit amount must be positive.")
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("BEGIN")
        cur.execute("SELECT balance FROM accounts WHERE acct_number = ? FOR UPDATE", (acct_number,))
        row = cur.fetchone()
        if not row:
            raise ValueError("Account not found.")
        new_balance = row["balance"] + amount
        cur.execute("UPDATE accounts SET balance = ? WHERE acct_number = ?", (new_balance, acct_number))
        cur.execute("INSERT INTO transactions (acct_number, type, amount, timestamp, balance_after) VALUES (?,?,?,?,?)",
                    (acct_number, "DEPOSIT", amount, datetime.datetime.utcnow().isoformat(), new_balance))
        conn.commit()
        print(f"Deposited {format_currency(amount)}. New balance: {format_currency(new_balance)}")
    except:
        conn.rollback()
        raise
    finally:
        conn.close()

def withdraw(acct_number: str, amount: int):
    if amount <= 0:
        raise ValueError("Withdraw amount must be positive.")
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("BEGIN")
        cur.execute("SELECT balance FROM accounts WHERE acct_number = ? FOR UPDATE", (acct_number,))
        row = cur.fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row["balance"] < amount:
            raise ValueError("Insufficient funds.")
        new_balance = row["balance"] - amount
        cur.execute("UPDATE accounts SET balance = ? WHERE acct_number = ?", (new_balance, acct_number))
        cur.execute("INSERT INTO transactions (acct_number, type, amount, timestamp, balance_after) VALUES (?,?,?,?,?)",
                    (acct_number, "WITHDRAW", amount, datetime.datetime.utcnow().isoformat(), new_balance))
        conn.commit()
        print(f"Withdrawn {format_currency(amount)}. New balance: {format_currency(new_balance)}")
    except:
        conn.rollback()
        raise
    finally:
        conn.close()

def mini_statement(acct_number: str, limit: int = 5):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT type, amount, timestamp, balance_after FROM transactions WHERE acct_number = ? ORDER BY id DESC LIMIT ?",
                (acct_number, limit))
    rows = cur.fetchall()
    conn.close()
    if not rows:
        print("No transactions found.")
        return
    print("Last transactions:")
    for r in rows:
        ts = r["timestamp"]
        print(f"{ts[:19]} | {r['type']:8} | Amount: {format_currency(r['amount']):>8} | Bal after: {format_currency(r['balance_after'])}")

def change_pin(acct_number: str, old_pin: str, new_pin: str):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT pin_hash, pin_salt FROM accounts WHERE acct_number = ?", (acct_number,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise ValueError("Account not found.")
    _, h_old = hash_pin(old_pin, row["pin_salt"])
    if h_old != row["pin_hash"]:
        conn.close()
        raise ValueError("Old PIN incorrect.")
    new_salt, new_hash = hash_pin(new_pin)
    cur.execute("UPDATE accounts SET pin_hash = ?, pin_salt = ? WHERE acct_number = ?", (new_hash, new_salt, acct_number))
    conn.commit()
    conn.close()
    print("PIN changed successfully.")

def main_menu():
    print("\n----- Welcome to PyATM -----")
    print("1. Create account")
    print("2. Login")
    print("3. Exit")

def logged_in_menu(acct_number, name):
    print(f"\n--- Account: {acct_number} | Name: {name} ---")
    print("1. Balance")
    print("2. Deposit")
    print("3. Withdraw")
    print("4. Mini-statement")
    print("5. Change PIN")
    print("6. Logout")

def run_console():
    init_db()
    while True:
        main_menu()
        choice = input("Choose: ").strip()
        if choice == "1":
            name = input("Name: ").strip()
            while True:
                pin = getpass.getpass("Set 4-digit PIN: ").strip()
                if len(pin) >= 4 and pin.isdigit():
                    pin2 = getpass.getpass("Confirm PIN: ").strip()
                    if pin == pin2:
                        break
                    else:
                        print("PIN mismatch. Try again.")
                else:
                    print("PIN should be numeric and at least 4 digits.")
            initial = input("Initial deposit (integer, optional, default 0): ").strip()
            initial_val = int(initial) if initial else 0
            acct = create_account(name, pin, initial_val)
            print(f"Please note your account number: {acct}")
        elif choice == "2":
            acct_number = input("Account number: ").strip()
            pin = getpass.getpass("PIN: ").strip()
            if verify_login(acct_number, pin):
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute("SELECT name FROM accounts WHERE acct_number = ?", (acct_number,))
                name = cur.fetchone()["name"]
                conn.close()
                print(f"Login successful. Welcome, {name}!")
                while True:
                    logged_in_menu(acct_number, name)
                    c2 = input("Choose: ").strip()
                    try:
                        if c2 == "1":
                            bal = get_balance(acct_number)
                            print(f"Balance: {format_currency(bal)}")
                        elif c2 == "2":
                            amt = int(input("Deposit amount (integer): ").strip())
                            deposit(acct_number, amt)
                        elif c2 == "3":
                            amt = int(input("Withdraw amount (integer): ").strip())
                            withdraw(acct_number, amt)
                        elif c2 == "4":
                            mini_statement(acct_number, limit=5)
                        elif c2 == "5":
                            old = getpass.getpass("Old PIN: ").strip()
                            new = getpass.getpass("New PIN: ").strip()
                            if len(new) < 4 or not new.isdigit():
                                print("New PIN must be numeric and at least 4 digits.")
                            else:
                                change_pin(acct_number, old, new)
                        elif c2 == "6":
                            print("Logged out.")
                            break
                        else:
                            print("Invalid option.")
                    except Exception as e:
                        print("Error:", e)
            else:
                print("Login failed. Check account number / PIN.")
        elif choice == "3":
            print("Goodbye.")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    run_console()
