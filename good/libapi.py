import libuser
import os
import random
import hashlib
import re
import jwt
from time import time

from pathlib import Path

secret = os.environ.get('SECRET_KEY')
not_after = 60 # 1 minute

def _get_secret():
    if not secret:
        raise RuntimeError('SECRET_KEY environment variable is not set')
    return secret


def keygen(username, password=None, login=True):

    if login:
        if not libuser.login(username, password):
            return None

    now = time()
    token = jwt.encode({
        'username': username,
        'nbf': now,
        'exp': now + not_after
        }, _get_secret(), algorithm='HS256').decode()

    return token


def authenticate(request):

    if 'authorization' not in request.headers:
        return None

    try:
        authtype, token = request.headers['authorization'].split(' ')
    except Exception as e:
        print(e)
        return None

    if authtype.lower() != 'bearer':
        print('not bearer')
        return None

    try:
        decoded = jwt.decode(token, _get_secret(), algorithms=['HS256'])
    except Exception as e:
        print(e)
        return None

    return decoded['username']

