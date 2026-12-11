import libuser
import secrets
import hashlib
import re

from pathlib import Path


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    key = hashlib.sha256(secrets.token_bytes(256)).hexdigest()
    ident = hashlib.sha256(key.encode()).hexdigest()

    if not re.fullmatch(r'[A-Za-z0-9_.-]+', username) or '..' in username:
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
        print('removing', f)
        f.unlink()

    keyfile = '/tmp/vulpy.apikey.{}.{}'.format(username, ident)

    Path(keyfile).touch()

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if not re.fullmatch(r'[0-9a-f]{64}', key):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.*.' + hashlib.sha256(key.encode()).hexdigest()):
        return f.name.split('.')[2]

    return None

