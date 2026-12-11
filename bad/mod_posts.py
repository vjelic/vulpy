import secrets
import sqlite3
from flask import Blueprint, flash, render_template, redirect, request, g, session

import libposts
import libuser

mod_posts = Blueprint('mod_posts', __name__, template_folder='templates')


@mod_posts.route('/')
@mod_posts.route('/<username>')
def do_view(username=None):

    if not username:
        if 'username' in g.session:
            username = g.session['username']

    posts = libposts.get_posts(username)
    users = libuser.userlist()

    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    return render_template('posts.view.html', posts=posts, username=username, users=users, csrf_token=session['csrf_token'])


@mod_posts.route('/', methods=['POST'])
def do_create():

    if 'username' not in g.session:
        return redirect('/user/login')

    csrf_token = session.get('csrf_token')
    form_token = request.form.get('csrf_token')

    if not csrf_token or not form_token or not secrets.compare_digest(csrf_token, form_token):
        flash("Invalid CSRF token")
        return redirect('/')

    if request.method == 'POST':

        username = g.session['username']
        text = request.form.get('text')

        libposts.post(username, text)

    return redirect('/')

