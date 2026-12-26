"""Standalone CLI helper to safely create an admin account.

Never modifies or deletes existing user accounts and never prints passwords.
Usage:
    python create_admin.py
"""

import getpass
import re
import sys

import mysql.connector
from werkzeug.security import generate_password_hash

from database import get_db_connection, load_env_file

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def main():
    load_env_file()

    print("=== JobPortal Admin Account Setup ===")
    name = input("Admin full name: ").strip()
    if not name or len(name) > 100:
        print("Error: Name is required and must be 100 characters or fewer.")
        sys.exit(1)

    email = input("Admin email address: ").strip()
    if not email or len(email) > 100 or not EMAIL_PATTERN.match(email):
        print("Error: Please enter a valid email address (100 characters or fewer).")
        sys.exit(1)

    password = getpass.getpass("Admin password (min 8 characters): ")
    if len(password) < 8:
        print("Error: Admin password must be at least 8 characters long.")
        sys.exit(1)

    confirm = getpass.getpass("Confirm admin password: ")
    if password != confirm:
        print("Error: Passwords do not match.")
        sys.exit(1)

    hashed_password = generate_password_hash(password)

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True, buffered=True)

        cursor.execute("SELECT id FROM users WHERE email = %s LIMIT 1", (email,))
        if cursor.fetchone():
            print("Error: An account with that email already exists. Existing accounts were not modified.")
            sys.exit(1)

        cursor.execute(
            """INSERT INTO users (name, email, password, role, is_active)
            VALUES (%s, %s, %s, %s, 1)""",
            (name, email, hashed_password, "admin"),
        )
        connection.commit()
        print("Admin account created successfully.")
    except mysql.connector.Error as exc:
        print(f"Database error: {exc.msg}")
        sys.exit(1)
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()


if __name__ == "__main__":
    main()
