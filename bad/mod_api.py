from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash, jsonify
import libuser
import libsession
import libposts
import libapi
from jsonschema import validate, ValidationError

import time


mod_api = Blueprint('mod_api', __name__, template_folder='templates')

login_attempts = {}
LOGIN_MAX_ATTEMPTS = 5
LOGIN_TIME_WINDOW = 60

key_schema = {
    "type" : "object",
    "required": [ "username", "password" ],
    "properties" : {
        "username" : {"type" : "string", "pattern" : "^[a-zA-Z0-9_.-]+$"},
        "password" : {"type" : "string"},
    },
}


post_schema = {
    "type" : "object",
    "required": [ "text" ],
    "properties" : {
        "text" : {"type" : "string"},
    },
}


@mod_api.route('/key', methods=['POST'])
def do_key_create():
    data = request.get_json()

    client_ip = request.remote_addr or 'unknown'
    now = time.time()
    record = login_attempts.setdefault(client_ip, { 'attempts' : 0, 'first_attempt' : now })
    if now - record['first_attempt'] > LOGIN_TIME_WINDOW:
        record['attempts'] = 0
        record['first_attempt'] = now
    if record['attempts'] >= LOGIN_MAX_ATTEMPTS:
        return jsonify({'error': 'too many login attempts'}), 429
    record['attempts'] += 1

    try:
        validate(data, key_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': key_schema}), 400

    key = libapi.keygen(data['username'], data['password'])

    if key:
        return jsonify({'key': key}), 200
    else:
        return jsonify({'error': 'invalid login'}), 403


@mod_api.route('/post/<username>', methods=['GET'])
def do_post_list(username):
    posts = libposts.get_posts(username)

    return jsonify(posts)


@mod_api.route('/post', methods=['POST'])
def do_post_create():

    data = { 'username' : libapi.authenticate(request) }

    if not data['username']:
        return jsonify({'error': 'invalid authentication'}), 401

    payload = request.get_json() or {}
    data.update({ k: payload[k] for k in post_schema['properties'] if k in payload })

    try:
        validate(data, post_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': post_schema}), 400

    libposts.post(data['username'], data['text'])
    return "You are awesome! Post created."


