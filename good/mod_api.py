import logging
import time

from flask import Blueprint, render_template, redirect, request, g, session, make_response, flash, jsonify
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
        "username" : {"type" : "string", "pattern": "^[a-z]+$"},
        "password" : {"type" : "string"},
    },
    "additionalProperties": False,
}


post_schema = {
    "type" : "object",
    "required": [ "text" ],
    "properties" : {
        "text" : {"type" : "string"},
    },
    "additionalProperties": False,
}


key_attempts = {}
key_max_attempts = 5
key_window = 60


@mod_api.route('/key', methods=['POST'])
def do_key_create():
    data = request.get_json()

    try:
        validate(data, key_schema)
    except ValidationError:
        return jsonify({'error': 'invalid schema', 'schema': key_schema}, 400)

    now = time.time()
    client = request.remote_addr
    record = key_attempts.get(client)
    if record is None or now - record['first'] > key_window:
        record = {'attempts': 0, 'first': now}
        key_attempts[client] = record

    if record['attempts'] >= key_max_attempts:
        return jsonify({'error': 'too many login attempts, please try again later'}), 429

    record['attempts'] += 1

    key = libapi.keygen(data['username'], data['password'])

    if key:
        key_attempts.pop(client, None)
        return jsonify({'key': key}), 200
    else:
        return jsonify({'error': 'invalid login'}), 200


@mod_api.route('/post/<username>', methods=['GET'])
def do_post_list(username):
    posts = libposts.get_posts(username)

    return jsonify(posts)


sensitive_fields = {'password', 'token', 'secret', 'api_key', 'apikey', 'authorization'}


def redact(data):
    if isinstance(data, dict):
        return {k: '[REDACTED]' if k.lower() in sensitive_fields else redact(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [redact(item) for item in data]
    else:
        return data


@mod_api.route('/post', methods=['POST'])
def do_post_create():

    username = libapi.authenticate(request)

    if not username:
        return jsonify({'error': 'invalid authentication'}), 401

    logging.info("POST /api/post body: %s", redact(request.get_json()))
    return "You are awesome! Post created."


