#!/usr/bin/env python3

import os
import sqlite3


def db_init_users():

    users = []
    for username in ('admin', 'elliot', 'tim'):
        password = os.environ.get(f'{username.upper()}_INITIAL_PASSWORD')
        if not password:
            raise ValueError(
                f"{username.upper()}_INITIAL_PASSWORD environment variable is not set. "
                "Please set it to a strong, unique password before running "
                "the application setup."
            )
        users.append((username, password))

    conn = sqlite3.connect('db_users.sqlite')
    c = conn.cursor()
    c.execute("CREATE TABLE users (username text, password text, failures int, mfa_enabled int, mfa_secret text)")

    for u,p in users:
        c.execute("INSERT INTO users (username, password, failures, mfa_enabled, mfa_secret) VALUES (?, ?, ?, ?, ?)", (u, p, 0, 0, ''))

    conn.commit()
    conn.close()


def db_init_posts():

    conn = sqlite3.connect('db_posts.sqlite')
    c = conn.cursor()
    c.execute("CREATE TABLE posts (date date, username text, text text)")

    conn.commit()
    conn.close()


if __name__ == '__main__':

    try:
        os.remove('db_users.sqlite')
    except FileNotFoundError:
        pass

    try:
        os.remove('db_posts.sqlite')
    except FileNotFoundError:
        pass

    db_init_users()
    db_init_posts()

