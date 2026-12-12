import hmac
import sqlite3
import libuser

try:
    from argon2 import PasswordHasher
    _ph = PasswordHasher()
except Exception:
    _ph = None


def _verify_password(stored, password):
    stored = stored or ''
    if _ph is not None and stored.startswith('$argon2'):
        from argon2.exceptions import VerifyMismatchError
        try:
            _ph.verify(stored, password)
            return True
        except VerifyMismatchError:
            return False
    return hmac.compare_digest(str(stored), str(password))


def _hash_password(password):
    if _ph is not None:
        return _ph.hash(password)
    return password


def login(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    user = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if user and _verify_password(user['password'], password):
        if _ph is not None and not str(user['password'] or '').startswith('$argon2'):
            c.execute("UPDATE users SET password = ? WHERE username = ?", (_hash_password(password), username))
            conn.commit()
        return user['username']
    else:
        return False


def create(username, password):

    conn = sqlite3.connect('db_users.sqlite')
    c = conn.cursor()

    c.execute("INSERT INTO users (username, password, failures, mfa_enabled, mfa_secret) VALUES (?, ?, ?, ?, ?)", (username, _hash_password(password), 0, 0, ''))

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

    c.execute("UPDATE users SET password = ? WHERE username = ?", (_hash_password(password), username))
    conn.commit()

    return True


def password_complexity(password):
    if not isinstance(password, str) or len(password) < 8:
        return False
    if not any(c.islower() for c in password):
        return False
    if not any(c.isupper() for c in password):
        return False
    if not any(c.isdigit() for c in password):
        return False
    return True

