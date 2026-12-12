import libuser
import hashlib
import re
import secrets
import tempfile

from pathlib import Path

SAFE_NAME = re.compile(r'\A[A-Za-z0-9_-]+\Z')


def _validate_name(name):
    if not isinstance(name, str) or not SAFE_NAME.match(name):
        return None
    return name


def _within_tmp(path):
    tmpdir = Path(tempfile.gettempdir()).resolve()
    try:
        return tmpdir in path.resolve().parents
    except OSError:
        return False


def keygen(username, password=None):

    if password:
        if not libuser.login(username, password):
            return None

    key = secrets.token_hex(32)

    safe_username = _validate_name(username)
    if safe_username is None:
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.' + safe_username + '.*'):
        if not _within_tmp(f):
            continue
        print('removing', f)
        f.unlink()

    keyfile = Path('/tmp/') / 'vulpy.apikey.{}.{}'.format(safe_username, key)

    keyfile.touch(mode=0o600)

    return key


def authenticate(request):
    if 'X-APIKEY' not in request.headers:
        return None

    key = request.headers['X-APIKEY']

    if _validate_name(key) is None:
        return None

    for f in Path('/tmp/').glob('vulpy.apikey.*.' + key):
        if not _within_tmp(f):
            continue
        return f.name.split('.')[2]

    return None

