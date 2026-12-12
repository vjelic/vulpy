import sqlite3
import hmac
import secrets
import time
from collections import defaultdict, deque
from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash
import libuser
import libsession
import libmfa

mod_user = Blueprint('mod_user', __name__, template_folder='templates')

login_attempts = defaultdict(deque)
LOGIN_ATTEMPT_WINDOW = 60
LOGIN_ATTEMPT_LIMIT = 5


@mod_user.route('/login', methods=['GET', 'POST'])
def do_login():

    session.pop('username', None)

    if request.method == 'POST':

        now = time.time()
        attempts = login_attempts[request.remote_addr]
        while attempts and now - attempts[0] > LOGIN_ATTEMPT_WINDOW:
            attempts.popleft()

        if len(attempts) >= LOGIN_ATTEMPT_LIMIT:
            flash("Too many login attempts, please try again later")
            return render_template('user.login.mfa.html')

        username = request.form.get('username')
        password = request.form.get('password')
        otp = request.form.get('otp')

        attempts.append(now)

        username = libuser.login(username, password)

        if not username:
            flash("Invalid user or password");
            return render_template('user.login.mfa.html')

        if libmfa.mfa_is_enabled(username):
            if not libmfa.mfa_validate(username, otp):
                flash("Invalid OTP");
                return render_template('user.login.mfa.html')

        response = make_response(redirect('/'))
        response = libsession.create(request=request, response=response, username=username)
        return response

    return render_template('user.login.mfa.html')


@mod_user.route('/create', methods=['GET', 'POST'])
def do_create():

    session.pop('username', None)

    if request.method == 'POST':

        expected_token = session.get('csrf_token')
        if not expected_token or not hmac.compare_digest(expected_token, request.form.get('csrf_token', '')):
            flash("Invalid or missing CSRF token")
            return redirect('/user/create')

        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('password')

        session['username'] = libuser.login(username, password)

        if session['username']:
            return redirect('/')

    if not session.get('csrf_token'):
        session['csrf_token'] = secrets.token_hex(32)

    return render_template('user.create.html', csrf_token=session['csrf_token'])


@mod_user.route('/chpasswd', methods=['GET'])
def do_chpasswd_get():
    if not session.get('csrf_token'):
        session['csrf_token'] = secrets.token_hex(32)
    hidden = '<input type="hidden" name="csrf_token" value="{}">'.format(session['csrf_token'])
    response = make_response(render_template('user.chpasswd.html'))
    response.set_data(response.get_data(as_text=True).replace('<form method="POST"', '<form method="POST">' + hidden, 1))
    return response


@mod_user.route('/chpasswd', methods=['POST'])
def do_chpasswd_post():

    if 'username' not in g.session:
        return redirect('/')

    expected_token = session.get('csrf_token')
    if not expected_token or not hmac.compare_digest(expected_token, request.form.get('csrf_token', '')):
        flash("Invalid or missing CSRF token")
        return redirect('/user/login')

    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    new_password_again = request.form.get('new_password_again')

    if not libuser.login(g.session['username'], current_password):
        flash("Invalid current password")
        return render_template('user.chpasswd.html')

    if new_password != new_password_again:
        flash("The passwords don't match")
        return render_template('user.chpasswd.html')

    if not libuser.is_password_allowed(new_password):
        flash("The password don't comply our requirements, please, choose another one.")
        return render_template('user.chpasswd.html')

    libuser.password_set(g.session['username'], new_password)
    return redirect('/')
    flash("Password changed")

