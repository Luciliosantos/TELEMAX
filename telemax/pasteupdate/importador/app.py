import json
import os
import re
import secrets
import sqlite3
from flask import Flask, request, jsonify, Response, abort, send_from_directory

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "data", "links.db")
TOKEN_FILE = os.environ.get(
    "JSONBOT_ADMIN_TOKEN_FILE",
    os.path.join(BASE, "admin_token.txt")
)
try:
    with open(TOKEN_FILE, "r") as f:
        ADMIN_TOKEN = f.read().strip()
except OSError:
    ADMIN_TOKEN = ""
PUBLIC_BASE_URL = os.environ.get(
    "JSONBOT_PUBLIC_URL", "https://paste.lsnet.shop"
).rstrip("/")

app = Flask(__name__)
app.json.sort_keys = False
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024

def connect():
    con = sqlite3.connect(DB)
    con.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id TEXT PRIMARY KEY,
            content TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    return con

def valid_json(raw):
    try:
        value = json.loads(raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(value, dict):
        return None
    return value

def authorized():
    return bool(ADMIN_TOKEN) and secrets.compare_digest(
        request.headers.get("Authorization", ""),
        "Bearer " + ADMIN_TOKEN
    )

@app.get("/health")
def health():
    return jsonify({"status": "ok"})

@app.post("/api/links")
def create_link():
    if not authorized():
        abort(401)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Envie um objeto JSON válido"}), 400
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    link_id = secrets.token_urlsafe(9)
    with connect() as con:
        con.execute(
            "INSERT INTO links(id, content) VALUES (?, ?)",
            (link_id, raw)
        )
    return jsonify({
        "id": link_id,
        "url": PUBLIC_BASE_URL + "/raw/" + link_id
    }), 201

@app.put("/api/links/<link_id>")
def update_link(link_id):
    if not authorized():
        abort(401)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Envie um objeto JSON válido"}), 400
    raw = json.dumps(data, ensure_ascii=False, indent=2)
    with connect() as con:
        cur = con.execute(
            "UPDATE links SET content=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (raw, link_id)
        )
        if cur.rowcount == 0:
            return jsonify({"error": "Link não encontrado"}), 404
    return jsonify({
        "id": link_id,
        "url": PUBLIC_BASE_URL + "/raw/" + link_id
    })

@app.get("/raw/<link_id>")
def read_link(link_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,30}", link_id):
        abort(404)
    with connect() as con:
        row = con.execute(
            "SELECT content FROM links WHERE id=?", (link_id,)
        ).fetchone()
    if row is None:
        abort(404)
    return Response(
        row[0],
        content_type="application/json; charset=utf-8",
        headers={"Cache-Control": "no-store"}
    )


UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.get("/files/<filename>")
def download_apk(filename):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,50}\\.apk", filename):
        abort(404)
    path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.isfile(path):
        abort(404)
    return send_from_directory(UPLOAD_DIR, filename, as_attachment=True)


# EDITOR_VISUAL_INSTALADO
import hashlib
import hmac
import time
from urllib.parse import parse_qsl

def _editor_bot_token():
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    if token:
        return token
    try:
        for line in open(os.path.join(BASE, "telegram.env"), encoding="utf-8"):
            if line.startswith("TELEGRAM_BOT_TOKEN="):
                return line.strip().split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    return ""

def _editor_user(init_data):
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", "")
        auth_date = int(pairs.get("auth_date", "0"))
        if not received_hash or abs(time.time() - auth_date) > 86400:
            return None
        token = _editor_bot_token()
        if not token:
            return None
        check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret = hmac.new(b"WebAppData", token.encode(), hashlib.sha256).digest()
        expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, received_hash):
            return None
        user = json.loads(pairs.get("user", "{}"))
        return str(user["id"])
    except Exception:
        return None

def _editor_db():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS links (
        id TEXT PRIMARY KEY, content TEXT NOT NULL,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    columns = [r[1] for r in con.execute("PRAGMA table_info(links)")]
    if "user_id" not in columns:
        con.execute("ALTER TABLE links ADD COLUMN user_id TEXT")
    return con

@app.get("/editor")
def editor_page():
    return Response(r"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<title>Editor JSON</title>
<style>
*{box-sizing:border-box}
html{min-height:100%;background:var(--tg-theme-bg-color,#111827)}
body{
  font-family:system-ui,-apple-system,sans-serif;
  font-size:16px;line-height:1.5;
  margin:0;padding:14px;
  padding-bottom:24px;
  background:var(--tg-theme-bg-color,#111827);
  color:var(--tg-theme-text-color,#fff)
}
h2{font-size:21px;margin:4px 0 8px}
p{margin:0 0 14px;color:var(--tg-theme-hint-color,#aaa)}
textarea{
  display:block;width:100%;
  height:calc(100dvh - 210px);
  min-height:320px;
  padding:14px;
  border:1px solid var(--tg-theme-hint-color,#667085);
  border-radius:12px;
  background:var(--tg-theme-secondary-bg-color,#202938);
  color:var(--tg-theme-text-color,#fff);
  font-family:ui-monospace,SFMono-Regular,Consolas,monospace;
  font-size:14px;line-height:1.55;
  tab-size:2;white-space:pre;overflow:auto;
  resize:vertical;outline:none;
  -webkit-text-size-adjust:100%
}
textarea:focus{border-color:var(--tg-theme-button-color,#2481cc)}
button{
  display:block;width:100%;
  min-height:48px;padding:13px;
  margin-top:12px;border:0;border-radius:10px;
  font-size:16px;font-weight:700;
  background:var(--tg-theme-button-color,#2481cc);
  color:var(--tg-theme-button-text-color,#fff)
}
#status{
  white-space:pre-wrap;overflow-wrap:anywhere;
  margin:12px 0;padding-bottom:8px;font-size:14px
}
</style></head><body>
<h2>Editor de JSON</h2><p>Edite o conteúdo completo e toque em Salvar.</p>
<textarea id="json" spellcheck="false" placeholder="Carregando JSON..."></textarea>
<button id="save">Salvar alterações</button><div id="status"></div>
<script>
const tg=window.Telegram.WebApp; tg.ready(); tg.expand();
const id=new URLSearchParams(location.search).get("link_id");
const area=document.getElementById("json"), status=document.getElementById("status");
const headers={"Content-Type":"application/json","X-Telegram-Init-Data":tg.initData};
async function load(){
 if(!id){status.textContent="Link não informado.";return}
 try{
  const r=await fetch("/api/editor/"+encodeURIComponent(id),{headers});
  const d=await r.json(); if(!r.ok) throw Error(d.error||"Falha ao abrir");
  area.value=JSON.stringify(d.data,null,2); status.textContent="Versão atual: "+(d.data.Version||"não definida");
 }catch(e){status.textContent="Erro: "+e.message}
}
document.getElementById("save").onclick=async()=>{
 let data; try{data=JSON.parse(area.value);if(!data||Array.isArray(data)||typeof data!=="object")throw Error("O JSON precisa ser um objeto.")}catch(e){status.textContent="JSON inválido: "+e.message;return}
 status.textContent="Salvando...";
 try{
  const r=await fetch("/api/editor/"+encodeURIComponent(id),{method:"PUT",headers,body:JSON.stringify({data})});
  const d=await r.json(); if(!r.ok)throw Error(d.error||"Falha ao salvar");
  area.value=JSON.stringify(d.data,null,2);
  status.textContent="Salvo! Versão: "+d.data.Version+"\nLink permanente: "+d.url;
  tg.HapticFeedback?.notificationOccurred("success");
 }catch(e){status.textContent="Erro: "+e.message}
};
load();
</script></body></html>""", content_type="text/html; charset=utf-8")

def _editor_authorized(link_id):
    user_id = _editor_user(request.headers.get("X-Telegram-Init-Data", ""))
    if not user_id:
        return None, None, (jsonify({"error": "Autenticação do Telegram inválida. Abra pelo botão do bot."}), 401)
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,30}", link_id):
        return None, None, (jsonify({"error": "Identificador inválido."}), 400)
    con = _editor_db()
    row = con.execute("SELECT content,user_id FROM links WHERE id=?", (link_id,)).fetchone()
    if not row:
        con.close()
        return None, None, (jsonify({"error": "JSON não encontrado."}), 404)
    if not row[1] or str(row[1]) != user_id:
        con.close()
        return None, None, (jsonify({"error": "Você não tem permissão para editar este JSON."}), 403)
    return con, row, None




@app.get("/api/editor/<link_id>")
def editor_get(link_id):
    con, row, error = _editor_authorized(link_id)
    if error:
        return error
    con.close()
    try:
        data = json.loads(row[0])
    except ValueError:
        return jsonify({"error": "O conteúdo salvo não é JSON válido."}), 400
    return jsonify({"data": data})




@app.put("/api/editor/<link_id>")
def editor_save(link_id):
    con, row, error = _editor_authorized(link_id)
    if error:
        return error
    try:
        body = request.get_json(silent=True)
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            return jsonify({"error": "Envie um objeto JSON válido."}), 400
        old = json.loads(row[0])
        def version_parts(v):
            m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", str(v))
            return [int(x) for x in m.groups()] if m else [1, 0, 0]
        a, b, c = version_parts(old.get("Version", "1.0.0"))
        c += 1
        if c > 9:
            c = 0
            b += 1
        if b > 9:
            b = 0
            a += 1
        data["Version"] = f"{a}.{b}.{c}"
        data["UrlUpdate"] = PUBLIC_BASE_URL + "/raw/" + link_id
        raw = json.dumps(data, ensure_ascii=False, indent=2)
        if len(raw.encode("utf-8")) > 256 * 1024:
            return jsonify({"error": "O JSON ultrapassa 256 KB."}), 413
        con.execute("""CREATE TABLE IF NOT EXISTS link_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT, link_id TEXT,
            content TEXT, saved_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        con.execute("INSERT INTO link_backups(link_id,content,saved_by) VALUES(?,?,?)",
                    (link_id, row[0], _editor_user(request.headers.get("X-Telegram-Init-Data", ""))))
        cur = con.execute("UPDATE links SET content=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
                          (raw, link_id))
        if cur.rowcount != 1:
            con.rollback()
            return jsonify({"error": "Não foi possível atualizar o JSON."}), 404
        con.commit()
        return jsonify({"data": data, "url": PUBLIC_BASE_URL + "/raw/" + link_id})
    except (ValueError, TypeError):
        return jsonify({"error": "JSON inválido."}), 400
    finally:
        con.close()


if __name__ == "__main__":
    connect().close()
    app.run(host="127.0.0.1", port=8765)
