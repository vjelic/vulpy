import sqlite3
import secrets
import time
from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash
import libuser
import libsession
import libmfa

mod_user = Blueprint('mod_user', __name__, template_folder='templates')


login_attempts = {}
login_max_attempts = 5
login_window = 60


@mod_user.route('/login', methods=['GET', 'POST'])
def do_login():

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    session.pop('username', None)

    if request.method == 'POST':

        expected_token = session.get('csrf_token')
        submitted_token = request.form.get('csrf_token', '')
        if not secrets.compare_digest(submitted_token, expected_token):
            flash("Invalid or missing CSRF token")
            return render_template('user.login.mfa.html', csrf_token=session['csrf_token'])

        now = time.time()
        client = request.remote_addr
        record = login_attempts.get(client)
        if record is None or now - record['first'] > login_window:
            record = {'attempts': 0, 'first': now}
            login_attempts[client] = record

        if record['attempts'] >= login_max_attempts:
            flash("Too many login attempts, please try again later")
            return render_template('user.login.mfa.html', csrf_token=session['csrf_token'])

        record['attempts'] += 1

        username = request.form.get('username')
        password = request.form.get('password')
        otp = request.form.get('otp')

        password_ok = libuser.login(username, password)
        mfa_ok = bool(password_ok) and (not libmfa.mfa_is_enabled(password_ok) or libmfa.mfa_validate(password_ok, otp))

        if not password_ok or not mfa_ok:
            flash("Invalid user or password");
            return render_template('user.login.mfa.html', csrf_token=session['csrf_token'])

        username = password_ok
        login_attempts.pop(client, None)

        response = make_response(redirect('/'))
        response = libsession.create(request=request, response=response, username=username)
        return response

    return render_template('user.login.mfa.html', csrf_token=session['csrf_token'])


@mod_user.route('/create', methods=['GET', 'POST'])
def do_create():

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    session.pop('username', None)

    if request.method == 'POST':

        expected_token = session.get('csrf_token')
        submitted_token = request.form.get('csrf_token', '')
        if not secrets.compare_digest(submitted_token, expected_token):
            flash("Invalid or missing CSRF token")
            return render_template('user.create.html', csrf_token=session['csrf_token'])

        now = time.time()
        client = request.remote_addr
        record = login_attempts.get(client)
        if record is None or now - record['first'] > login_window:
            record = {'attempts': 0, 'first': now}
            login_attempts[client] = record

        if record['attempts'] >= login_max_attempts:
            flash("Too many attempts, please try again later")
            return render_template('user.create.html', csrf_token=session['csrf_token'])

        record['attempts'] += 1

        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('password')

        session['username'] = libuser.login(username, password)

        if session['username']:
            login_attempts.pop(client, None)
            return redirect('/')

    return render_template('user.create.html', csrf_token=session['csrf_token'])


@mod_user.route('/chpasswd', methods=['GET'])
def do_chpasswd_get():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])


@mod_user.route('/chpasswd', methods=['POST'])
def do_chpasswd_post():

    if 'username' not in g.session:
        return redirect('/')

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    expected_token = session.get('csrf_token')
    submitted_token = request.form.get('csrf_token', '')
    if not secrets.compare_digest(submitted_token, expected_token):
        flash("Invalid or missing CSRF token")
        return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])

    now = time.time()
    client = request.remote_addr
    record = login_attempts.get(client)
    if record is None or now - record['first'] > login_window:
        record = {'attempts': 0, 'first': now}
        login_attempts[client] = record

    if record['attempts'] >= login_max_attempts:
        flash("Too many attempts, please try again later")
        return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])

    record['attempts'] += 1

    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    new_password_again = request.form.get('new_password_again')

    password_ok = libuser.login(g.session['username'], current_password)
    if not password_ok:
        flash("Invalid current password")
        return render_template('user.chpasswd.html')

    if new_password != new_password_again:
        flash("The passwords don't match")
        return render_template('user.chpasswd.html')

    if not libuser.is_password_allowed(new_password):
        flash("The password don't comply our requirements, please, choose another one.")
        return render_template('user.chpasswd.html')

    libuser.password_set(g.session['username'], new_password)
    login_attempts.pop(client, None)
    return redirect('/')
    flash("Password changed")

