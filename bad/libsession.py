import json

from cryptography.fernet import Fernet

fernet = Fernet('JHtM1wEt1I1J9N_Evjwqr3yYauXIqSxYzFnRhcf0ZG0=')
ttl = 7200


def create(response, username):
    session = fernet.encrypt(json.dumps({'username': username}).encode())
    response.set_cookie(
        'vulpy_session',
        session,
        secure=True,
        httponly=True,
        samesite='Lax',
    )
    return response


def load(request):

    session = {}
    cookie = request.cookies.get('vulpy_session')

    try:
        if cookie:
            session = json.loads(fernet.decrypt(cookie.encode(), ttl=ttl))
    except Exception:
        pass

    return session


def destroy(response):
    response.set_cookie(
        'vulpy_session',
        '',
        expires=0,
        secure=True,
        httponly=True,
        samesite='Lax',
    )
    return response
