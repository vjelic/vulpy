import sqlite3
import os
from binascii import hexlify, unhexlify
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def _hash(password, salt):
    kdf = Scrypt(
        salt=salt,
        length=32,
        n=2**14,
        r=8,
        p=1,
        backend=default_backend()
    )
    return hexlify(kdf.derive(password.encode())).decode()


def _ensure_salt_column(c, conn):
    try:
        c.execute("ALTER TABLE users ADD COLUMN salt text")
        conn.commit()
    except sqlite3.OperationalError:
        pass


def login(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    user = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if not user:
        return False

    keys = user.keys()
    if 'salt' in keys:
        salt_hex = user['salt']
    else:
        salt_hex = None

    if salt_hex:
        if _hash(password, unhexlify(salt_hex)) != user['password']:
            return False
    else:
        if user['password'] != password:
            return False
        _ensure_salt_column(c, conn)
        salt = os.urandom(16)
        c.execute("UPDATE users SET password = ?, salt = ? WHERE username = ?",
                  (_hash(password, salt), hexlify(salt).decode(), username))
        conn.commit()

    return user['username']


def create(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    c = conn.cursor()

    c.execute("INSERT INTO users (username, password, failures, mfa_enabled, mfa_secret) VALUES (?, ?, ?, ?, ?)", (username, password, 0, 0, ''))

    conn.commit()
    conn.close()


def userlist():

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    users = c.execute("SELECT * FROM users").fetchall()

    if not users:
        return []
    else:
        return [ user['username'] for user in users ]


def password_change(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    _ensure_salt_column(c, conn)
    salt = os.urandom(16)
    c.execute("UPDATE users SET password = ?, salt = ? WHERE username = ?",
              (_hash(password, salt), hexlify(salt).decode(), username))
    conn.commit()

    return True


def password_complexity(password):
    return bool(password) and len(password) >= 8

