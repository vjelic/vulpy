import sqlite3
from urllib.parse import urlsplit

from flask import Blueprint, render_template, redirect, request, g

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

    return render_template('posts.view.html', posts=posts, username=username, users=users)


@mod_posts.route('/', methods=['POST'])
def do_create():

    if 'username' not in g.session:
        return redirect('/user/login')

    if request.method == 'POST':

        origin = request.headers.get('Origin') or request.headers.get('Referer')
        origin_parts = urlsplit(origin) if origin else None
        host_parts = urlsplit(request.host_url)
        if not origin_parts or (origin_parts.scheme, origin_parts.netloc.lower()) != (host_parts.scheme, host_parts.netloc.lower()):
            return redirect('/')

        username = g.session['username']
        text = request.form.get('text')

        libposts.post(username, text)

    return redirect('/')

