from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash, jsonify
from time import time, sleep
import libuser
import libsession
import libposts
import libapi
from jsonschema import validate, ValidationError


mod_api = Blueprint('mod_api', __name__, template_folder='templates')

key_schema = {
    "type" : "object",
    "required": [ "username", "password" ],
    "properties" : {
        "username" : {"type" : "string"},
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


login_attempts = {}
MAX_ATTEMPTS = 5
TIME_WINDOW_SECONDS = 60


@mod_api.route('/key', methods=['POST'])
def do_key_create():
    data = request.get_json()

    try:
        validate(data, key_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': key_schema}), 400

    client = request.remote_addr or 'unknown'
    now = time()
    record = login_attempts.get(client)

    if record is None or now - record['first_attempt'] > TIME_WINDOW_SECONDS:
        record = { 'attempts': 0, 'first_attempt': now }
        login_attempts[client] = record

    if record['attempts'] >= MAX_ATTEMPTS:
        return jsonify({'error': 'too many attempts'}), 429

    record['attempts'] += 1

    key = libapi.keygen(data['username'], data['password'])

    if key:
        login_attempts.pop(client, None)
        return jsonify({'key': key}), 200
    else:
        sleep(0.5)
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

    json_payload = request.get_json(silent=True) or {}
    data['text'] = json_payload.get('text')

    try:
        validate(data, post_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': post_schema}), 400

    libposts.post(data['username'], data['text'])
    return "You are awesome! Post created."


