"""Paste Update: publicação pública de JSON e gestão privada pela conta TELEMAX."""
import json
import re
import secrets
import sqlite3
from pathlib import Path
from flask import Blueprint, abort, g, jsonify, make_response, render_template, request, url_for
from ..security import csrf_ok, audit

bp = Blueprint('pasteupdate', __name__, url_prefix='/paste-update')
DB_PATH = Path('/opt/telemax/app/telemax/instance/paste_update_source.db')
MAX_JSON = 256 * 1024
ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,30}$')


def _db():
    con = sqlite3.connect(str(DB_PATH), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA busy_timeout=15000')
    con.execute('''CREATE TABLE IF NOT EXISTS links (
        id TEXT PRIMARY KEY, content TEXT NOT NULL,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP, user_id TEXT, edit_hash TEXT)''')
    cols = {r['name'] for r in con.execute('PRAGMA table_info(links)')}
    if 'edit_hash' not in cols:
        con.execute('ALTER TABLE links ADD COLUMN edit_hash TEXT')
    con.execute('''CREATE TABLE IF NOT EXISTS link_backups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, link_id TEXT NOT NULL,
        content TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)''')
    con.commit()
    return con


def _user_id():
    return str(g.user['id']) if g.get('user') else None


def _require_user():
    if not g.get('user'):
        return jsonify(error='Entre na sua conta TELEMAX para administrar links.', login=url_for('auth.login')), 401
    return None


def _valid_payload(data):
    if not isinstance(data, dict):
        return None
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    if len(raw.encode('utf-8')) > MAX_JSON:
        return None
    return raw


def _public_url(link_id):
    return request.url_root.rstrip('/') + url_for('pasteupdate.raw_link', link_id=link_id)


def _csrf_error():
    if not csrf_ok():
        return jsonify(error='Sessão de segurança inválida. Atualize a página e tente novamente.'), 400
    return None


@bp.get('/')
def home():
    return render_template('pasteupdate/index.html')


@bp.post('/api/links')
def create_link():
    denied = _require_user()
    if denied: return denied
    denied = _csrf_error()
    if denied: return denied
    body = request.get_json(silent=True) or {}
    raw = _valid_payload(body.get('data'))
    if raw is None:
        return jsonify(error='Envie um objeto JSON válido de até 256 KB.'), 400
    link_id = secrets.token_urlsafe(9)
    con = _db()
    try:
        con.execute('INSERT INTO links(id,content,user_id,edit_hash) VALUES(?,?,?,NULL)',
                    (link_id, raw, _user_id()))
        con.commit()
    finally:
        con.close()
    audit(g.user['id'], 'paste_update_create', 'paste_update_link', link_id, ip=request.remote_addr)
    return jsonify(id=link_id, url=_public_url(link_id)), 201


@bp.get('/api/links')
def list_links():
    denied = _require_user()
    if denied: return denied
    con = _db()
    try:
        rows = con.execute('SELECT id,content,updated_at FROM links WHERE user_id=? ORDER BY updated_at DESC',
                           (_user_id(),)).fetchall()
        out = []
        for row in rows:
            try:
                data = json.loads(row['content'])
                title = data.get('Name') or data.get('name') or 'JSON'
            except Exception:
                title = 'JSON'
            out.append({'id': row['id'], 'title': str(title)[:80],
                        'updated_at': row['updated_at'], 'url': _public_url(row['id'])})
    finally:
        con.close()
    return jsonify(items=out)


@bp.get('/raw/<link_id>')
def raw_link(link_id):
    if not ID_RE.fullmatch(link_id): abort(404)
    con = _db()
    try: row = con.execute('SELECT content FROM links WHERE id=?', (link_id,)).fetchone()
    finally: con.close()
    if not row: abort(404)
    resp = make_response(row['content'])
    resp.headers['Content-Type'] = 'application/json; charset=utf-8'
    resp.headers['Cache-Control'] = 'no-store'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@bp.get('/api/links/<link_id>')
def get_link(link_id):
    denied = _require_user()
    if denied: return denied
    if not ID_RE.fullmatch(link_id): abort(404)
    con = _db()
    try:
        row = con.execute('SELECT id,content,updated_at FROM links WHERE id=? AND user_id=?',
                          (link_id, _user_id())).fetchone()
    finally: con.close()
    if not row: return jsonify(error='Link não encontrado na sua conta.'), 404
    # Resposta JSON manual: jsonify do Flask pode ordenar as chaves alfabeticamente.
    # Aqui mantemos a ordem exata armazenada pelo publicador, inclusive dentro de arrays/objetos.
    payload = {'id': row['id'], 'data': json.loads(row['content']),
               'updated_at': row['updated_at'], 'url': _public_url(link_id)}
    return make_response(json.dumps(payload, ensure_ascii=False), 200,
                         {'Content-Type': 'application/json; charset=utf-8',
                          'Cache-Control': 'no-store'})


@bp.put('/api/links/<link_id>')
def update_link(link_id):
    denied = _require_user()
    if denied: return denied
    denied = _csrf_error()
    if denied: return denied
    if not ID_RE.fullmatch(link_id): abort(404)
    body = request.get_json(silent=True) or {}
    raw = _valid_payload(body.get('data'))
    if raw is None: return jsonify(error='JSON inválido ou maior que 256 KB.'), 400
    con = _db()
    try:
        row = con.execute('SELECT content FROM links WHERE id=? AND user_id=?',
                          (link_id, _user_id())).fetchone()
        if not row: return jsonify(error='Link não encontrado na sua conta.'), 404
        con.execute('INSERT INTO link_backups(link_id,content) VALUES(?,?)', (link_id, row['content']))
        con.execute('UPDATE links SET content=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?',
                    (raw, link_id, _user_id()))
        con.commit()
    finally: con.close()
    audit(g.user['id'], 'paste_update_edit', 'paste_update_link', link_id, ip=request.remote_addr)
    return jsonify(id=link_id, url=_public_url(link_id),
                   message='JSON atualizado. O link permanente foi mantido.')


@bp.get('/api/links/<link_id>/backups')
def backups(link_id):
    denied = _require_user()
    if denied: return denied
    if not ID_RE.fullmatch(link_id): abort(404)
    con = _db()
    try:
        row = con.execute('SELECT id FROM links WHERE id=? AND user_id=?', (link_id, _user_id())).fetchone()
        if not row: return jsonify(error='Link não encontrado na sua conta.'), 404
        rows = con.execute('SELECT id,created_at FROM link_backups WHERE link_id=? ORDER BY id DESC LIMIT 100',
                           (link_id,)).fetchall()
    finally: con.close()
    return jsonify(backups=[dict(r) for r in rows])
