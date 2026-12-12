import json
import base64
import hashlib
import hmac
import os

secret_key = os.environ.get('SESSION_SECRET')
if not secret_key:
    raise RuntimeError("SESSION_SECRET environment variable is not set.")


def _sign(payload):
    return hmac.new(secret_key.encode(), payload, hashlib.sha256).hexdigest()


def create(response, username):
    session = base64.b64encode(json.dumps({'username': username}).encode())
    response.set_cookie('vulpy_session', session.decode() + '.' + _sign(session), secure=True, httponly=True, samesite='Lax')
    return response


def load(request):

    session = {}
    cookie = request.cookies.get('vulpy_session')

    try:
        if cookie:
            payload, _, signature = cookie.rpartition('.')
            if payload and hmac.compare_digest(signature, _sign(payload.encode())):
                session = json.loads(base64.b64decode(payload))
    except Exception:
        pass

    return session


def destroy(response):
    response.set_cookie('vulpy_session', '', expires=0, secure=True, httponly=True, samesite='Lax')
    return response

