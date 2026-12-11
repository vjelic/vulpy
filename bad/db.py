
import os
import sqlite3
from passlib.hash import pbkdf2_sha256

def db_init():

    admin_password = os.environ.get('ADMIN_INITIAL_PASSWORD')
    if not admin_password:
        raise ValueError(
            "ADMIN_INITIAL_PASSWORD environment variable is not set. "
            "Please set it to a strong, unique password before running "
            "the application setup."
        )
    john_password = os.environ.get('JOHN_INITIAL_PASSWORD')
    if not john_password:
        raise ValueError(
            "JOHN_INITIAL_PASSWORD environment variable is not set. "
            "Please set it to a strong, unique password before running "
            "the application setup."
        )
    tim_password = os.environ.get('TIM_INITIAL_PASSWORD')
    if not tim_password:
        raise ValueError(
            "TIM_INITIAL_PASSWORD environment variable is not set. "
            "Please set it to a strong, unique password before running "
            "the application setup."
        )

    users = [
        ('admin', pbkdf2_sha256.encrypt(admin_password)),
        ('john', pbkdf2_sha256.encrypt(john_password)),
        ('tim', pbkdf2_sha256.encrypt(tim_password))
    ]

    conn = sqlite3.connect('users.sqlite')
    c = conn.cursor()
    c.execute("DROP TABLE users")
    c.execute("CREATE TABLE users (user text, password text, failures int)")

    for u,p in users:
        c.execute("INSERT INTO users (user, password, failures) VALUES (?, ?, ?)", (u, p, 0))

    conn.commit()
    conn.close()


if __name__ == '__main__':
    db_init()

