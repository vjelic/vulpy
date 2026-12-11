import secrets
import sqlite3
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

    session.pop('username', None)

    if request.method == 'POST':

        username = request.form.get('username')
        password = request.form.get('password')
        otp = request.form.get('otp')

        now = time.time()
        client = (request.remote_addr, username)
        record = login_attempts.get(client)

        if not record or now - record['first'] > login_window:
            record = {'attempts': 0, 'first': now}
            login_attempts[client] = record

        if record['attempts'] >= login_max_attempts:
            flash("Too many login attempts, please try again later")
            return render_template('user.login.mfa.html')

        record['attempts'] += 1

        username = libuser.login(username, password)

        if not username:
            flash("Invalid user or password");
            return render_template('user.login.mfa.html')

        if libmfa.mfa_is_enabled(username):
            if not libmfa.mfa_validate(username, otp):
                flash("Invalid OTP");
                return render_template('user.login.mfa.html')

        login_attempts.pop(client, None)

        response = make_response(redirect('/'))
        response = libsession.create(request=request, response=response, username=username)
        return response

    return render_template('user.login.mfa.html')


@mod_user.route('/create', methods=['GET', 'POST'])
def do_create():

    session.pop('username', None)

    if request.method == 'POST':

        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('password')

        now = time.time()
        client = (request.remote_addr, username)
        record = login_attempts.get(client)

        if not record or now - record['first'] > login_window:
            record = {'attempts': 0, 'first': now}
            login_attempts[client] = record

        if record['attempts'] >= login_max_attempts:
            flash("Too many login attempts, please try again later")
            return render_template('user.create.html')

        record['attempts'] += 1

        session['username'] = libuser.login(username, password)

        if session['username']:
            login_attempts.pop(client, None)
            return redirect('/')

    return render_template('user.create.html')


@mod_user.route('/chpasswd', methods=['GET'])
def do_chpasswd_get():
    session['csrf_token'] = secrets.token_urlsafe(32)
    return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])


@mod_user.route('/chpasswd', methods=['POST'])
def do_chpasswd_post():

    if 'username' not in g.session:
        return redirect('/')

    csrf_expected = session.get('csrf_token')
    if not csrf_expected or not secrets.compare_digest(request.form.get('csrf_token', ''), csrf_expected):
        flash("Invalid or missing CSRF token")
        return redirect('/user/chpasswd')

    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    new_password_again = request.form.get('new_password_again')

    if not libuser.login(g.session['username'], current_password):
        flash("Invalid current password")
        return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])

    if new_password != new_password_again:
        flash("The passwords don't match")
        return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])

    if not libuser.is_password_allowed(new_password):
        flash("The password don't comply our requirements, please, choose another one.")
        return render_template('user.chpasswd.html', csrf_token=session['csrf_token'])

    libuser.password_set(g.session['username'], new_password)
    return redirect('/')
    flash("Password changed")

