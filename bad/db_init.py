#!/usr/bin/env python3

import os
import sqlite3


def db_init_users():

    users = [
        ('admin', os.environ.get('ADMIN_PASSWORD')),
        ('elliot', os.environ.get('ELLIOT_PASSWORD')),
        ('tim', os.environ.get('TIM_PASSWORD'))
    ]

    for u,p in users:
        if p is None:
            raise RuntimeError('missing seed password for user %s: set %s_PASSWORD environment variable' %(u, u.upper()))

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

