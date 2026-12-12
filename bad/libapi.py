import libuser
import secrets
import re

from pathlib import Path


def _validate_name(value):
    if not value or not re.fullmatch(r'[a-zA-Z0-9_-]+', value):
        return False
    return True


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    key = secrets.token_hex(32)

    if not _validate_name(username):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.' + username + '.*'):
        print('removing', f)
        f.unlink()

    keyfile = '/tmp/vulpy.apikey.{}.{}'.format(username, key)

    Path(keyfile).touch()

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if not _validate_name(key):
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.*.' + key):
        return f.name.split('.')[2]

    return None

