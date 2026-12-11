import re
import libuser
import secrets
import hashlib

from pathlib import Path

SAFE_NAME_RE = re.compile(r'[a-zA-Z0-9_.-]+\Z')


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    key = hashlib.sha256(secrets.token_bytes(256)).hexdigest()

    if not SAFE_NAME_RE.match(username or ''):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
        print('removing', f)
        f.unlink()

    keyfile = '/tmp/vulpy.apikey.{}.{}'.format(username, hashlib.sha256(key.encode()).hexdigest())

    Path(keyfile).touch()

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if not SAFE_NAME_RE.match(key or ''):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.*.' + hashlib.sha256(key.encode()).hexdigest()):
        return f.name.split('.')[2]

    return None

