import sqlite3
import libuser


def login(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    user = c.execute("SELECT * FROM users WHERE username = ? and password = ?", (username, password)).fetchone()

    if user:
        return user['username']
    else:
        return False


def login_failures(username):

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    columns = [ r[1] for r in c.execute("PRAGMA table_info(users)").fetchall() ]
    if 'failures' not in columns:
        c.execute("ALTER TABLE users ADD COLUMN failures int DEFAULT 0")
        conn.commit()

    user = c.execute("SELECT failures FROM users WHERE username = ?", (username,)).fetchone()

    if user:
        return user['failures'] or 0
    else:
        return 0


def login_failed(username):

    login_failures(username)

    conn = sqlite3.connect('db_users.sqlite')
    c = conn.cursor()

    c.execute("UPDATE users SET failures = failures + 1 WHERE username = ?", (username,))
    conn.commit()


def login_succeeded(username):

    conn = sqlite3.connect('db_users.sqlite')
    c = conn.cursor()

    c.execute("UPDATE users SET failures = 0 WHERE username = ?", (username,))
    conn.commit()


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

    c.execute("UPDATE users SET password = ? WHERE username = ?", (password, username))
    conn.commit()

    return True


def password_complexity(password):
    return True

