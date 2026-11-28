"""
server.py - Penyimpanan file terenkripsi (cloud storage sederhana).

Prinsip: server HANYA menerima dan menyimpan ciphertext (kontainer HCS1).
Enkripsi/dekripsi dilakukan di browser (static/hybrid.js); kunci privat RSA
tidak pernah dikirim ke server. Server memvalidasi format kontainer dan
menyimpan hash SHA-256 ciphertext untuk pengecekan integritas penyimpanan.

Jalankan:  python server.py   ->  http://127.0.0.1:5000
"""
import hashlib
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path

from flask import Flask, g, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

from hybrid_crypto import MAGIC, DecryptionError, parse_container, load_public_key

BASE = Path(__file__).parent
DATA = Path(os.environ.get("HCS_DATA", BASE / "data"))
STORE = DATA / "blobs"
STORE.mkdir(parents=True, exist_ok=True)

app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config.update(
    SECRET_KEY=os.environ.get("HCS_SECRET") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=256 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
)


def db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DATA / "meta.sqlite3")
        g.db.row_factory = sqlite3.Row
        g.db.executescript(
            """CREATE TABLE IF NOT EXISTS users(
                 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                 pw_hash TEXT NOT NULL, public_key TEXT NOT NULL);
               CREATE TABLE IF NOT EXISTS files(
                 id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL,
                 plain_size INTEGER, enc_size INTEGER, sha256 TEXT NOT NULL,
                 created REAL NOT NULL);"""
        )
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def need_login():
    if "uid" not in session:
        return jsonify(error="Belum login"), 401
    return None


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.post("/api/register")
def register():
    j = request.get_json(force=True)
    u, pw, pub = j.get("username", "").strip(), j.get("password", ""), j.get("public_key", "")
    if not (3 <= len(u) <= 32) or len(pw) < 8:
        return jsonify(error="Username 3-32 karakter, password minimal 8 karakter"), 400
    try:
        key = load_public_key(pub.encode())
        if key.key_size < 2048:
            return jsonify(error="Kunci RSA minimal 2048 bit"), 400
    except Exception:
        return jsonify(error="Public key tidak valid"), 400
    try:
        db().execute("INSERT INTO users(username,pw_hash,public_key) VALUES(?,?,?)",
                     (u, generate_password_hash(pw), pub))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Username sudah dipakai"), 409
    return jsonify(ok=True)


@app.post("/api/login")
def login():
    j = request.get_json(force=True)
    row = db().execute("SELECT * FROM users WHERE username=?", (j.get("username", ""),)).fetchone()
    if not row or not check_password_hash(row["pw_hash"], j.get("password", "")):
        return jsonify(error="Username/password salah"), 401
    session.clear()
    session["uid"] = row["id"]
    return jsonify(ok=True, username=row["username"], public_key=row["public_key"])


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/files")
def upload():
    if (r := need_login()):
        return r
    f = request.files.get("file")
    name = os.path.basename(request.form.get("name", "tanpa-nama"))[:200]
    if not f:
        return jsonify(error="File tidak ada"), 400
    blob = f.read()
    try:
        parse_container(blob)  # validasi format; server tidak bisa membaca isi
    except DecryptionError:
        return jsonify(error="Bukan kontainer HCS1 terenkripsi - upload ditolak"), 400
    fid = uuid.uuid4().hex
    (STORE / fid).write_bytes(blob)
    db().execute("INSERT INTO files VALUES(?,?,?,?,?,?,?)",
                 (fid, session["uid"], name, int(request.form.get("plain_size", 0)),
                  len(blob), hashlib.sha256(blob).hexdigest(), time.time()))
    db().commit()
    return jsonify(ok=True, id=fid, enc_size=len(blob))


@app.get("/api/files")
def list_files():
    if (r := need_login()):
        return r
    rows = db().execute("SELECT id,name,plain_size,enc_size,sha256,created FROM files "
                        "WHERE user_id=? ORDER BY created DESC", (session["uid"],)).fetchall()
    return jsonify(files=[dict(r) for r in rows])


def _own(fid):
    return db().execute("SELECT * FROM files WHERE id=? AND user_id=?", (fid, session["uid"])).fetchone()


@app.get("/api/files/<fid>/download")
def download(fid):
    if (r := need_login()):
        return r
    row = _own(fid)
    if not row:
        return jsonify(error="Tidak ditemukan"), 404
    path = STORE / row["id"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
        return jsonify(error="Integritas penyimpanan gagal (hash tidak cocok)"), 500
    return send_file(path, mimetype="application/octet-stream", download_name=row["name"] + ".hcs")


@app.delete("/api/files/<fid>")
def delete(fid):
    if (r := need_login()):
        return r
    row = _own(fid)
    if not row:
        return jsonify(error="Tidak ditemukan"), 404
    (STORE / row["id"]).unlink(missing_ok=True)
    db().execute("DELETE FROM files WHERE id=?", (fid,))
    db().commit()
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
