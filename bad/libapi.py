import libuser
import re
import secrets
import tempfile
import hashlib

from pathlib import Path


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    key = hashlib.sha256(str(secrets.randbits(2048)).encode()).hexdigest()

    if not re.fullmatch(r'[a-zA-Z0-9_-]+', username):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
        print('removing', f)
        f.unlink()

    keyfile = Path(tempfile.gettempdir()) / 'vulpy.apikey.{}.{}'.format(username, key)

    Path(keyfile).touch()

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if not re.fullmatch(r'[a-fA-F0-9]+', key):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.*.' + key):
        return f.name.split('.')[2]

    return None

