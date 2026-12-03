"""GamingHub multi-comptes.

- Chaque visiteur crée son compte depuis la page de connexion.
- Chaque compte possède ses données, sa configuration réseau et sa clé OpenXBL.
- Les mots de passe sont hachés et les clés OpenXBL sont chiffrées en base.
- Le secret serveur est conservé dans APP_SECRET_KEY (.env) ou server_secret.key.

Installation : pip install -r requirements.txt
Lancement local : python app.py
Accès réseau local : python app.py --lan

Stockage :
- En local (sans DATABASE_URL) : SQLite + fichiers JSON, comme avant.
- En ligne (Vercel) : définir DATABASE_URL (PostgreSQL, ex. Neon). Les comptes, clés
  OpenXBL chiffrées et données de chaque utilisateur sont alors conservés durablement.
"""
import hmac
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import struct
import sqlite3
import hashlib
import base64
from functools import wraps
import subprocess
import sys
import threading
import time
import urllib.parse
from html.parser import HTMLParser

import requests
from flask import Flask, Response, abort, jsonify, request, session, g, has_request_context
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
from cryptography import x509
from cryptography.x509.oid import NameOID

BASE = "https://xbl.io/api/v2/"
ALLOWED = ("account", "achievements", "dvr/screenshots", "dvr/gameclips", "presence")
TTL = 180  # secondes : évite de dépasser la limite de requêtes gratuites
CACHE = {}


def load_env():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


load_env()
app = Flask(__name__)
APP_SECRET = os.environ.get("APP_SECRET_KEY") or os.environ.get("SECRET_KEY")
if not APP_SECRET:
    # Secret local stable, indépendant des comptes et des clés OpenXBL des utilisateurs.
    secret_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_secret.key")
    try:
        with open(secret_path, "rb") as _f:
            APP_SECRET = _f.read().decode("utf-8")
    except OSError:
        APP_SECRET = base64.urlsafe_b64encode(os.urandom(48)).decode("ascii")
        try:
            with open(secret_path, "w", encoding="utf-8") as _f:
                _f.write(APP_SECRET)
        except OSError:
            pass  # disque en lecture seule (Vercel) : définir APP_SECRET_KEY
app.config.update(SECRET_KEY=APP_SECRET, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1")
HERE = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.environ.get("DATABASE_PATH", os.path.join(HERE, "gaminghub_users.sqlite3"))
_KEY = base64.urlsafe_b64encode(hashlib.sha256(APP_SECRET.encode("utf-8")).digest())
_CIPHER = Fernet(_KEY)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_PG = DATABASE_URL.startswith(("postgres://", "postgresql://"))
if USE_PG:
    import psycopg2
    import psycopg2.extras
    INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg2.IntegrityError)
else:
    INTEGRITY_ERRORS = (sqlite3.IntegrityError,)


class _PGConn:
    """Petit adaptateur PostgreSQL qui imite l'usage de sqlite3 utilisé dans ce fichier."""

    def __init__(self):
        self.con = psycopg2.connect(DATABASE_URL, connect_timeout=10)

    def execute(self, sql, params=()):
        cur = self.con.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute(sql.replace("?", "%s"), params)
        return cur

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.con.commit()
            else:
                self.con.rollback()
        finally:
            self.con.close()
        return False


def db():
    if USE_PG:
        return _PGConn()
    con = sqlite3.connect(DB_FILE, timeout=20)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        if USE_PG:
            con.execute("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, xbl_key TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now())")
            con.execute("CREATE TABLE IF NOT EXISTS user_files (user_id INTEGER NOT NULL, name TEXT NOT NULL, content TEXT NOT NULL, PRIMARY KEY (user_id, name))")
        else:
            con.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, xbl_key TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")

_DB_READY = False

def ensure_db():
    global _DB_READY
    if not _DB_READY:
        init_db()
        _DB_READY = True

if not USE_PG:
    init_db()

def current_user_id():
    return session.get("user_id") if has_request_context() else None

def user_file(path):
    uid = current_user_id()
    if not uid:
        return path
    name = os.path.basename(path)
    folder = os.path.join(HERE, "users_data", str(uid))
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, name)

def get_user_key():
    uid = current_user_id()
    if not uid:
        return ""
    with db() as con:
        row = con.execute("SELECT xbl_key FROM users WHERE id=?", (uid,)).fetchone()
    if not row or not row["xbl_key"]:
        return ""
    try:
        return _CIPHER.decrypt(row["xbl_key"].encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""

@app.before_request
def guard():
    if request.path in ("/", "/manifest.webmanifest", "/icon.svg"):
        return None
    if USE_PG:
        ensure_db()
    if request.path.startswith("/api/auth/"):
        return None
    if not session.get("user_id"):
        return jsonify(error="Connexion requise"), 401

@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
        return jsonify(error="Identifiant : 3 à 30 caractères (lettres, chiffres, . _ -)."), 400
    if len(password) < 10 or len(password) > 200:
        return jsonify(error="Choisis un mot de passe de 10 caractères minimum."), 400
    try:
        with db() as con:
            if USE_PG:
                uid = con.execute("INSERT INTO users(username,password_hash) VALUES(?,?) RETURNING id",
                                  (username, generate_password_hash(password))).fetchone()["id"]
            else:
                cur = con.execute("INSERT INTO users(username,password_hash) VALUES(?,?)",
                                  (username, generate_password_hash(password)))
                uid = cur.lastrowid
    except INTEGRITY_ERRORS:
        return jsonify(error="Cet identifiant est déjà utilisé."), 409
    session.clear(); session["user_id"] = uid; session["username"] = username
    return jsonify(ok=True, username=username)

@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    body = request.get_json(silent=True) or {}
    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))
    with db() as con:
        row = con.execute("SELECT id,username,password_hash FROM users WHERE username=?", (username,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify(error="Identifiant ou mot de passe incorrect."), 401
    session.clear(); session["user_id"] = row["id"]; session["username"] = row["username"]
    return jsonify(ok=True, username=row["username"])

@app.route("/api/auth/me")
def auth_me():
    if not session.get("user_id"):
        return jsonify(authenticated=False)
    return jsonify(authenticated=True, username=session.get("username", ""))

@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    session.clear()
    return jsonify(ok=True)

@app.route("/api/settings/xbl", methods=["GET", "POST"])
def settings_xbl():
    uid = session["user_id"]
    if request.method == "POST":
        key = str((request.get_json(silent=True) or {}).get("key", "")).strip()
        if len(key) > 500:
            return jsonify(error="Clé trop longue."), 400
        encrypted = _CIPHER.encrypt(key.encode("utf-8")).decode("ascii") if key else ""
        with db() as con:
            con.execute("UPDATE users SET xbl_key=? WHERE id=?", (encrypted, uid))
        return jsonify(ok=True, configured=bool(key))
    return jsonify(configured=bool(get_user_key()))


@app.route("/api/xbl/<path:p>")
def xbl(p):
    key = get_user_key()
    if not key:
        return jsonify(error="Ajoute ta propre clé OpenXBL dans les paramètres de ton compte."), 400
    if ".." in p or p not in ALLOWED:
        abort(404)
    cache_key = (session.get("user_id"), p)
    hit = CACHE.get(cache_key)
    if hit and not request.args.get("fresh") and time.time() - hit[0] < TTL:
        return Response(hit[1], 200, mimetype="application/json")
    try:
        r = requests.get(
            BASE + p,
            headers={"X-Authorization": key, "Accept": "application/json"},
            timeout=20,
        )
    except requests.RequestException as e:
        return jsonify(error="Réseau : " + str(e)), 502
    if r.status_code == 200:
        CACHE[cache_key] = (time.time(), r.content)
    return Response(r.content, r.status_code, mimetype="application/json")



DATA_FILE = os.path.join(HERE, "data.json")
NET_FILE = os.path.join(HERE, "net.json")
HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,100}$")
DEFAULT_TARGETS = {"Internet (Cloudflare)": "1.1.1.1", "Internet (Google)": "8.8.8.8"}
SAMPLES = {}
LOCK = threading.Lock()
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024


def read_json(path, default):
    if USE_PG:
        if not has_request_context():
            return default
        with db() as con:
            row = con.execute("SELECT content FROM user_files WHERE user_id=? AND name=?",
                              (current_user_id() or 0, os.path.basename(path))).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["content"])
        except ValueError:
            return default
    path = user_file(path)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    if USE_PG:
        with db() as con:
            con.execute("INSERT INTO user_files(user_id,name,content) VALUES(?,?,?) "
                        "ON CONFLICT (user_id,name) DO UPDATE SET content=EXCLUDED.content",
                        (current_user_id() or 0, os.path.basename(path), json.dumps(obj, ensure_ascii=False)))
        return
    path = user_file(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        shutil.copyfile(path, path + ".bak")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, path)


def daily_backup():
    if USE_PG:
        return  # en ligne : la base de données remplace les sauvegardes sur disque
    data_path = user_file(DATA_FILE)
    d = os.path.join(os.path.dirname(data_path), "backups")
    os.makedirs(d, exist_ok=True)
    if os.path.exists(data_path):
        shutil.copyfile(data_path, os.path.join(d, "data-%s.json" % time.strftime("%Y%m%d")))
    for old in sorted(os.listdir(d))[:-14]:
        os.remove(os.path.join(d, old))


@app.route("/api/backup")
def backup():
    body = json.dumps(read_json(DATA_FILE, {}), ensure_ascii=False, indent=1)
    return Response(body, mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=mon-gaming-%s.json" % time.strftime("%Y%m%d")})


@app.route("/api/data", methods=["GET", "POST"])
def data():
    if request.method == "POST":
        d = request.get_json(silent=True)
        if not isinstance(d, dict):
            return jsonify(error="JSON invalide"), 400
        write_json(DATA_FILE, d)
        daily_backup()
        return jsonify(ok=True)
    return jsonify(read_json(DATA_FILE, {}))


def targets():
    t = {}
    c = read_json(NET_FILE, {}).get("console", "")
    if c and HOST_RE.match(c):
        t[XBOX_NAME] = c
    t.update(DEFAULT_TARGETS)
    return t


def ping(host):
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", "1000", host]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=4).stdout
    except Exception:
        return None
    m = re.search(r"[=<]\s*([\d.,]+)\s*ms", out)
    return float(m.group(1).replace(",", ".")) if m else None


EVENTS_FILE = os.path.join(HERE, "events.json")
FAILS = {}
XBOX_NAME = "Xbox (réseau local)"


def log_event(folder, name, v):
    """Journal des coupures, rangé dans le dossier de chaque compte (utilisable hors requête)."""
    key = (folder, name)
    f = FAILS.get(key, 0)
    FAILS[key] = f + 1 if v is None else 0
    kind = "Coupure" if v is None and f + 1 == 2 else "Retour" if v is not None and f >= 2 else None
    if not kind:
        return
    path = os.path.join(folder, "events.json")
    try:
        with open(path, encoding="utf-8") as fh:
            ev = json.load(fh)
    except (OSError, ValueError):
        ev = []
    ev.append({"t": time.strftime("%d/%m %H:%M:%S"), "n": name, "k": kind})
    try:
        os.makedirs(folder, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(ev[-50:], fh, ensure_ascii=False)
    except OSError:
        pass


@app.route("/api/net/events")
def net_events():
    return jsonify(read_json(EVENTS_FILE, []))


def account_folders():
    """Dossiers de données : l'ancien dossier racine (s'il a un net.json) + un dossier par compte."""
    folders = [HERE] if os.path.exists(NET_FILE) else []
    base = os.path.join(HERE, "users_data")
    try:
        folders += [os.path.join(base, d) for d in sorted(os.listdir(base)) if os.path.isdir(os.path.join(base, d))]
    except OSError:
        pass
    return folders


def folder_console(folder):
    try:
        with open(os.path.join(folder, "net.json"), encoding="utf-8") as f:
            c = (json.load(f).get("console") or "").strip()
    except (OSError, ValueError, AttributeError):
        return ""
    return c if c and HOST_RE.match(c) else ""


def monitor():
    # Le thread n'a pas de session : il doit lire l'adresse de la Xbox dans le dossier de chaque compte.
    while True:
        plan = {}
        for folder in account_folders():
            t = dict(DEFAULT_TARGETS)
            c = folder_console(folder)
            if c:
                t[XBOX_NAME] = c
            plan[folder] = t
        results = {}
        for host in {h for t in plan.values() for h in t.values()} | set(DEFAULT_TARGETS.values()):
            v = ping(host)
            results[host] = v
            with LOCK:
                s = SAMPLES.setdefault(host, [])
                s.append(v)
                del s[:-60]
        for folder, t in plan.items():
            for name, host in t.items():
                log_event(folder, name, results[host])
        time.sleep(1)


@app.route("/api/net")
def net():
    out = {}
    with LOCK:
        for name, host in targets().items():
            s = list(SAMPLES.get(host, []))
            ok = [x for x in s if x is not None]
            w = ok[-30:]
            jit = round(sum(abs(a - b) for a, b in zip(w[1:], w[:-1])) / (len(w) - 1), 1) if len(w) > 1 else None
            out[name] = {
                "host": host,
                "samples": s,
                "last": round(s[-1], 1) if s and s[-1] is not None else None,
                "avg": round(sum(w) / len(w), 1) if w else None,
                "jitter": jit,
                "loss": round(100 * (len(s) - len(ok)) / len(s)) if s else 0,
            }
    return jsonify(targets=out)


@app.route("/api/net/config", methods=["GET", "POST"])
def net_config():
    if request.method == "POST":
        c = ((request.get_json(silent=True) or {}).get("console") or "").strip()
        if c and not HOST_RE.match(c):
            return jsonify(error="Adresse invalide"), 400
        body = request.get_json(silent=True) or {}
        lid = (body.get("liveid") or "").strip()
        if lid and not re.match(r"^[A-Za-z0-9]{1,32}$", lid):
            return jsonify(error="ID invalide"), 400
        previous = read_json(NET_FILE, {})
        write_json(NET_FILE, {"console": c, "liveid": lid or previous.get("liveid", ""),
                              "name": previous.get("name", "Xbox")})
    return jsonify(read_json(NET_FILE, {}))



UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"


def public_host(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0]).is_global for i in infos)


def fetch_page(url):
    for _ in range(5):
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname or u.port not in (None, 80, 443) or not public_host(u.hostname):
            raise ValueError("Lien refusé (adresse locale ou invalide)")
        r = requests.get(
            url,
            headers={"User-Agent": UA, "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8"},
            timeout=12,
            allow_redirects=False,
            stream=True,
        )
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
            url = urllib.parse.urljoin(url, r.headers["Location"])
            r.close()
            continue
        body = r.raw.read(1500000, decode_content=True)
        r.close()
        return r.status_code, body.decode(r.encoding or "utf-8", errors="replace"), url
    raise ValueError("Trop de redirections")


class Meta(HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta, self.title, self.ld = {}, "", []
        self._t = self._ld = False
        self._buf = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta":
            k = (a.get("property") or a.get("name") or a.get("itemprop") or "").lower()
            if k and a.get("content") is not None:
                self.meta.setdefault(k, a["content"])
        elif tag == "title":
            self._t = True
        elif tag == "script" and "ld+json" in (a.get("type") or ""):
            self._ld, self._buf = True, ""

    def handle_endtag(self, tag):
        if tag == "title":
            self._t = False
        elif tag == "script" and self._ld:
            self._ld = False
            self.ld.append(self._buf)

    def handle_data(self, d):
        if self._t:
            self.title += d
        if self._ld:
            self._buf += d


def num(v):
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = re.sub(r"[^\d.,]", "", str(v))
    if not s:
        return None
    if "," in s and "." in s:
        s = s.replace(".", "").replace(",", ".") if s.rfind(",") > s.rfind(".") else s.replace(",", "")
    else:
        s = s.replace(",", ".")
    try:
        return float(s)
    except ValueError:
        return None


def walk(o):
    if isinstance(o, list):
        for x in o:
            yield from walk(x)
    elif isinstance(o, dict):
        yield o
        for v in o.values():
            yield from walk(v)


def extract(text):
    p = Meta()
    try:
        p.feed(text)
    except Exception:
        pass
    m = p.meta
    title = m.get("og:title") or m.get("twitter:title") or p.title.strip()
    image = m.get("og:image") or m.get("twitter:image")
    price = num(m.get("product:price:amount") or m.get("og:price:amount"))
    cur = m.get("product:price:currency") or m.get("og:price:currency")
    done = False
    for raw in p.ld:
        try:
            j = json.loads(raw)
        except ValueError:
            continue
        for o in walk(j):
            t = o.get("@type")
            if "Product" not in (t if isinstance(t, list) else [t]):
                continue
            title = o.get("name") or title
            im = o.get("image")
            im = im[0] if isinstance(im, list) and im else im
            image = (im.get("url") if isinstance(im, dict) else im) or image
            of = o.get("offers")
            of = of[0] if isinstance(of, list) and of else of
            if isinstance(of, dict):
                pr = num(of.get("price") if of.get("price") is not None else of.get("lowPrice"))
                if pr is None and isinstance(of.get("priceSpecification"), dict):
                    pr = num(of["priceSpecification"].get("price"))
                if pr is not None:
                    price, cur = pr, of.get("priceCurrency") or cur
            done = True
            break
        if done:
            break
    return {"title": (title or "").strip()[:160], "image": image, "price": price, "currency": cur}


@app.route("/api/link", methods=["POST"])
def link():
    url = ((request.get_json(silent=True) or {}).get("url") or "").strip()
    if not url:
        return jsonify(error="Lien vide"), 400
    if "://" not in url:
        url = "https://" + url
    try:
        code, body, final = fetch_page(url)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    except requests.RequestException as e:
        return jsonify(error="Réseau : " + str(e)[:120]), 502
    if code >= 400:
        return jsonify(error="Le site a répondu %d (il bloque peut-être les robots). Ajoute le prix à la main." % code), 502
    d = extract(body)
    if d["image"]:
        d["image"] = urllib.parse.urljoin(final, d["image"])
    d["url"] = final
    d["site"] = urllib.parse.urlparse(final).hostname
    return jsonify(d)


LAN = "--lan" in sys.argv
EPIC = {"t": 0, "d": None}


@app.route("/manifest.webmanifest")
def manifest():
    m = {"name": "Mon Gaming", "short_name": "Gaming", "start_url": "/", "display": "standalone",
         "background_color": "#e8eee7", "theme_color": "#107c10",
         "icons": [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any"}]}
    return Response(json.dumps(m), mimetype="application/manifest+json")


@app.route("/icon.svg")
def icon():
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#107c10"/>'
           '<text x="50" y="68" font-size="58" font-family="Arial Black,Arial,sans-serif" font-weight="900" '
           'text-anchor="middle" fill="#f2fff0">G</text></svg>')
    return Response(svg, mimetype="image/svg+xml")


@app.route("/api/info")
def info():
    return jsonify(lan=("http://%s:5000" % lan_ip()) if LAN else "")


@app.route("/api/epic")
def epic():
    if EPIC["d"] and time.time() - EPIC["t"] < 3600:
        return jsonify(EPIC["d"])
    try:
        r = requests.get("https://store-site-backend-static.ak.epicgames.com/freeGamesPromotions",
                         params={"locale": "fr", "country": "FR", "allowCountries": "FR"},
                         headers={"User-Agent": UA}, timeout=15)
        els = r.json()["data"]["Catalog"]["searchStore"]["elements"]
    except Exception as e:
        return jsonify(error="Epic indisponible : " + str(e)[:100]), 502
    out = []
    for e in els:
        pr = e.get("promotions") or {}
        now = pr.get("promotionalOffers") or []
        up = pr.get("upcomingPromotionalOffers") or []
        state = "now" if now and now[0].get("promotionalOffers") else ("soon" if up and up[0].get("promotionalOffers") else None)
        if not state:
            continue
        o = (now if state == "now" else up)[0]["promotionalOffers"][0]
        if (o.get("discountSetting") or {}).get("discountPercentage") != 0:
            continue
        slug = e.get("productSlug") or e.get("urlSlug") or ""
        maps = (e.get("catalogNs") or {}).get("mappings") or []
        if maps and maps[0].get("pageSlug"):
            slug = maps[0]["pageSlug"]
        img = next((k["url"] for k in e.get("keyImages", []) if k.get("type") in ("OfferImageWide", "Thumbnail")), "")
        out.append({"title": e.get("title"), "state": state, "start": o.get("startDate"), "end": o.get("endDate"),
                    "image": img, "url": "https://store.epicgames.com/fr/p/" + slug if slug else "https://store.epicgames.com/fr/free-games"})
    EPIC.update(t=time.time(), d={"games": out})
    return jsonify(games=out)


TIME_FILE = os.path.join(HERE, "time.json")
IGNORE = {"home", "accueil", "xbox home", "écran d'accueil"}


def _read_sg_string(buf, pos):
    """Lit une SGString SmartGlass (longueur uint16, texte, terminateur nul)."""
    if pos + 2 > len(buf):
        raise ValueError("Champ SmartGlass incomplet")
    size = struct.unpack_from(">H", buf, pos)[0]
    pos += 2
    if size > 4096 or pos + size > len(buf):
        raise ValueError("Longueur SmartGlass invalide")
    value = buf[pos:pos + size].decode("utf-8", "replace").rstrip("\x00")
    pos += size
    if pos < len(buf) and buf[pos] == 0:
        pos += 1
    return value, pos


def _parse_smartglass_discovery(packet, address):
    """Extrait le nom et le Live ID du certificat X.509 de la réponse DD01."""
    if len(packet) < 14 or packet[:2] != b"\xdd\x01":
        return None
    # Les réponses Discovery sont des SimpleMessage sans charge utile chiffrée.
    payload = packet[6:]
    try:
        # Le champ ConsoleName commence à l’offset 8 : 4 octets de flags,
        # 2 octets de type et 2 octets réservés.
        pos = 8
        name, pos = _read_sg_string(payload, pos)
        _uuid, pos = _read_sg_string(payload, pos)
        if pos + 6 > len(payload):
            return None
        pos += 4  # Last Error
        cert_len = struct.unpack_from(">H", payload, pos)[0]
        pos += 2
        cert_bytes = payload[pos:pos + cert_len]
        if not cert_bytes or len(cert_bytes) != cert_len:
            return None
        cert = x509.load_der_x509_certificate(cert_bytes)
        live_id = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        live_id = live_id.strip()
        if not re.fullmatch(r"[A-Za-z0-9]{1,32}", live_id):
            return None
        return {"console": address, "name": name or "Xbox", "liveid": live_id}
    except Exception:
        return None


@app.route("/api/console/discover", methods=["POST"])
def console_discover():
    """Découvre une Xbox allumée sur le LAN et mémorise son Live ID automatiquement."""
    body = request.get_json(silent=True) or {}
    target = (body.get("console") or read_json(NET_FILE, {}).get("console") or "").strip()
    if target:
        try:
            if not ipaddress.ip_address(target).is_private:
                return jsonify(error="L’adresse doit être une IP privée du réseau local."), 400
        except ValueError:
            return jsonify(error="Adresse IP invalide."), 400
    # SmartGlass Discovery Request (DD00), client type Windows Desktop, versions 0 à 2.
    payload = struct.pack(">IHHH", 0, 3, 0, 2)
    packet = struct.pack(">HHH", 0xDD00, len(payload), 0) + payload
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    found = None
    seen = False
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.35)
        destinations = [("255.255.255.255", 5050), ("239.255.255.250", 5050)]
        if target:
            destinations.append((target, 5050))
        for dest in destinations:
            try:
                sock.sendto(packet, dest)
            except OSError:
                pass
        deadline = time.time() + 2.8
        while time.time() < deadline:
            try:
                data, peer = sock.recvfrom(8192)
            except socket.timeout:
                continue
            if target and peer[0] == target:
                seen = True
            result = _parse_smartglass_discovery(data, peer[0])
            if result and (not target or result["console"] == target):
                found = result
                break
    except OSError as e:
        return jsonify(error="Découverte réseau impossible : " + str(e)), 502
    finally:
        sock.close()
    if not found:
        reachable = bool(target) and ping(target) is not None
        if seen or reachable:
            c = read_json(NET_FILE, {})
            write_json(NET_FILE, {"console": target, "liveid": c.get("liveid", ""), "name": c.get("name", "Xbox")})
            if seen:
                w = "La Xbox répond, mais son identifiant n’a pas pu être lu. L’adresse est enregistrée : le graphique réseau fonctionne, pas encore l’allumage à distance."
            else:
                w = "La Xbox répond au ping mais pas à SmartGlass. L’adresse est enregistrée : le graphique réseau fonctionne. Pour la détecter, active les fonctionnalités à distance sur la console et autorise Python dans le pare-feu Windows (réseau privé)."
            return jsonify(ok=True, console=target, name=c.get("name", "Xbox"), configured=bool(c.get("liveid")), warning=w)
        if target:
            return jsonify(error="Aucune réponse de cette adresse (ni au ping, ni à SmartGlass). Vérifie l’IP dans les paramètres réseau de la Xbox et qu’elle est allumée."), 404
        return jsonify(error="Aucune Xbox détectée. Vérifie qu’elle est allumée, que SmartGlass est autorisé et que ton appareil est sur le même Wi-Fi/réseau."), 404
    write_json(NET_FILE, {"console": found["console"], "liveid": found["liveid"], "name": found["name"]})
    return jsonify(ok=True, console=found["console"], name=found["name"], configured=True)


@app.route("/api/console/on", methods=["POST"])
def console_on():
    c = read_json(NET_FILE, {})
    ip, lid = c.get("console", ""), c.get("liveid", "")
    try:
        private = ipaddress.ip_address(ip).is_private
    except ValueError:
        private = False
    if not ip or not lid or not private:
        return jsonify(error="Détecte d’abord ta Xbox lorsqu’elle est allumée, depuis le même réseau local."), 400
    # Power On Request DD02 : SGString = uint16 longueur + Live ID + zéro final.
    live_bytes = lid.encode("ascii")
    payload = struct.pack(">H", len(live_bytes)) + live_bytes + b"\x00"
    pkt = struct.pack(">HHH", 0xDD02, len(payload), 0) + payload
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _ in range(5):
            sock.sendto(pkt, (ip, 5050))
            time.sleep(0.35)
    except OSError as e:
        return jsonify(error="Envoi impossible : " + str(e)), 502
    finally:
        sock.close()
    return jsonify(ok=True, message="Commande SmartGlass envoyée à " + c.get("name", "ta Xbox"))


@app.route("/api/playtime")
def playtime():
    return jsonify(read_json(TIME_FILE, {"t": {}, "now": ""}))


def titles_in(o, me, out):
    if isinstance(o, list):
        for x in o:
            titles_in(x, me, out)
    elif isinstance(o, dict):
        if o.get("xuid") and str(o["xuid"]) != me:
            return
        if o.get("titleName") and o.get("placement") in (None, "Full"):
            out.append(o["titleName"])
        for v in o.values():
            titles_in(v, me, out)


def tracker():
    # Le suivi est exécuté séparément pour chaque compte avec sa propre clé OpenXBL.
    while True:
        try:
            with db() as con:
                users = con.execute("SELECT id,xbl_key FROM users WHERE xbl_key != ''").fetchall()
            for user in users:
                try:
                    key = _CIPHER.decrypt(user["xbl_key"].encode("ascii")).decode("utf-8")
                    h = {"X-Authorization": key, "Accept": "application/json"}
                    a = requests.get(BASE + "account", headers=h, timeout=20)
                    if a.status_code != 200:
                        continue
                    me = str(a.json()["profileUsers"][0]["id"])
                    r = requests.get(BASE + "presence", headers=h, timeout=20)
                    names = []
                    if r.status_code == 200:
                        titles_in(r.json(), me, names)
                    names = [n for n in names if n.lower() not in IGNORE]
                    folder = os.path.join(HERE, "users_data", str(user["id"]))
                    os.makedirs(folder, exist_ok=True)
                    path = os.path.join(folder, "time.json")
                    try:
                        with open(path, encoding="utf-8") as f:
                            d = json.load(f)
                    except (OSError, ValueError):
                        d = {"t": {}, "now": ""}
                    d["now"] = names[0] if names else ""
                    if names:
                        d.setdefault("t", {})[names[0]] = d.setdefault("t", {}).get(names[0], 0) + 2
                        day = time.strftime("%Y-%m-%d")
                        d.setdefault("d", {})[day] = d.setdefault("d", {}).get(day, 0) + 2
                        hr = str(time.localtime().tm_hour)
                        d.setdefault("hr", {})[hr] = d.setdefault("hr", {}).get(hr, 0) + 2
                    tmp = path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(d, f, ensure_ascii=False)
                    os.replace(tmp, path)
                except Exception:
                    continue
        except Exception:
            pass
        time.sleep(120)


@app.route("/")
def home():
    return Response(PAGE, mimetype="text/html")


def lan_ip():
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "IP-de-ton-PC"
    finally:
        s.close()


PAGE = r"""<!DOCTYPE html>
<html lang="fr" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>GamingHub</title>
<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#107c10"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><link rel="icon" href="/icon.svg"><link rel="apple-touch-icon" href="/icon.svg">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Archivo:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #f2f3f5;
  --surface: #ffffff;
  --surface-soft: #e8eaee;
  --text: #16181d;
  --muted: #5c6470;
  --accent: #107c10;
  --accent-contrast: #ffffff;
  --border: #d8dbe1;
  --danger: #c43d3d;
  --success: #107c10;
  color-scheme: light;
  font-synthesis: none;
  text-rendering: optimizeLegibility;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}
:root[data-theme="dark"] {
  --bg: #121316;
  --surface: #1b1d21;
  --surface-soft: #25282d;
  --text: #eceef1;
  --muted: #a0a7b1;
  --accent: #45c56a;
  --accent-contrast: #07130a;
  --border: #31353b;
  --danger: #ef7777;
  --success: #45c56a;
  color-scheme: dark;
}
:root[data-accent="blue"] { --accent: #287bd6; --accent-contrast: #fff; --success: #287bd6; }
:root[data-accent="red"] { --accent: #cf493f; --accent-contrast: #fff; --success: #cf493f; }
:root[data-accent="purple"] { --accent: #8956d8; --accent-contrast: #fff; --success: #8956d8; }
/* Alias conservés pour les composants historiques de l’interface. */
:root {
  --card: var(--surface);
  --ln: var(--border);
  --ink: var(--text);
  --mu: var(--muted);
  --ac: var(--accent);
  --acx: var(--accent-contrast);
  --ok: var(--success);
}
* { box-sizing: border-box; }
html { min-height: 100%; scroll-padding-top: 20px; }
body {
  min-width: 320px; min-height: 100vh; margin: 0;
  background: var(--bg); color: var(--text);
  font: 400 15px/1.55 "Archivo", system-ui, -apple-system, sans-serif; overflow-x: hidden;
}
button, input, select, textarea { font: inherit; }
button, a { -webkit-tap-highlight-color: transparent; }
main {
  width: min(100% - 40px, 1480px); margin: 0 auto;
  padding: 28px 0 64px;
}
header {
  display: flex; align-items: center; justify-content: space-between; gap: 18px;
  padding: 0 0 20px; margin: 0 0 22px; border-bottom: 1px solid var(--border);
}
.mark {
  color: var(--text); font: 800 clamp(1.7rem, 3.4vw, 2.4rem)/1 "Archivo", system-ui, sans-serif;
  letter-spacing: -.03em;
}
.date { color: var(--muted); font: 500 .7rem/1.5 "Archivo", monospace; text-align: right; }
nav {
  display: flex; gap: 5px; min-width: 0; margin: 0 0 24px;
  overflow-x: auto; scrollbar-width: thin; border-bottom: 1px solid var(--border);
}
nav button {
  flex: 0 0 auto; border: 0; border-bottom: 3px solid transparent; border-radius: 6px 6px 0 0;
  padding: 12px 14px 10px; background: transparent; color: var(--muted); cursor: pointer;
  font: 600 0.84rem "Archivo", system-ui, sans-serif;
  white-space: nowrap; transition: background .18s, color .18s, border-color .18s;
}
nav button:hover:not(.on) { background: var(--surface-soft); color: var(--text); }
nav button.on { color: var(--accent); border-bottom-color: var(--accent); background: color-mix(in srgb, var(--accent) 7%, transparent); }
#app { min-width: 0; }
#app > * { min-width: 0; }
h2 { margin: 32px 0 12px; color: var(--text); font: 700 1.1rem/1.3 "Archivo", system-ui, sans-serif; }
h3 { overflow-wrap: anywhere; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 0 0 22px; background: transparent; border: 0; }
.stat { min-width: 0; padding: 12px 0 0; border: 0; border-top: 2px solid var(--text); border-radius: 0; background: transparent; }
.stat b { display: block; color: var(--text); font: 800 clamp(1.7rem, 3vw, 2.25rem)/1.1 "Archivo", sans-serif; letter-spacing: -.04em; overflow-wrap: anywhere; }
.stat span { display: block; margin-top: 6px; color: var(--muted); font: 600 0.80rem "Archivo", system-ui, sans-serif; }
.hero { margin: 0 0 18px; padding: clamp(20px, 3vw, 30px); border-radius: 8px; background: var(--accent); color: var(--accent-contrast); }
.hero small { font: 600 0.82rem "Archivo", system-ui, sans-serif; opacity: .8; }
.hero h3 { margin: 8px 0 10px; font: 800 clamp(1.9rem, 4vw, 3rem)/1 "Archivo", sans-serif; letter-spacing: -.04em; }
.hero p { max-width: 58ch; margin: 0 0 8px; }
.note { margin-top: 12px; padding-top: 10px; border-top: 1px solid currentColor; font: 500 0.90rem "Archivo", system-ui, sans-serif; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr)); gap: 16px; }
.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 16px; }
.spec, .ncard { min-width: 0; padding: 18px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }
.spec { cursor: pointer; }
.spec h3 { margin: 10px 0 4px; font: 800 1.65rem/1.05 "Archivo", sans-serif; letter-spacing: -.035em; }
.ncard { margin-top: 14px; }
.ncard .top { display: flex; justify-content: space-between; gap: 12px; margin-bottom: 8px; }
.ncard canvas { display: block; width: 100%; margin-top: 10px; }
.row { display: flex; align-items: center; gap: 12px; min-width: 0; padding: 13px 10px; border-bottom: 1px solid var(--border); cursor: pointer; }
.tile { display: grid; place-items: center; flex: 0 0 42px; width: 42px; height: 42px; border-radius: 6px; background: var(--accent); color: var(--accent-contrast); font: 800 .95rem "Archivo", sans-serif; }
.tile.sq { background: var(--surface-soft); color: var(--text); font: 600 0.76rem "Archivo", system-ui, sans-serif; }
.mid { flex: 1 1 auto; min-width: 0; }
.mid b { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.meta { color: var(--muted); font: 400 .74rem/1.5 "Archivo", monospace; }
.end { display: flex; flex: 0 1 auto; align-items: center; justify-content: flex-end; gap: 9px; flex-wrap: wrap; min-width: 0; }
.stars { color: #d99a16; font-size: .8rem; letter-spacing: 1px; }
.chip { display: inline-flex; align-items: center; min-height: 23px; padding: 3px 8px; border: 1px solid var(--border); border-radius: 5px; color: var(--muted); font: 600 0.76rem "Archivo", system-ui, sans-serif; white-space: nowrap; }
.s1,.c1,.chip.ok { background: var(--accent); color: var(--accent-contrast); border-color: var(--accent); }
.s2,.c0,.hit { background: var(--surface-soft); color: var(--text); border-color: var(--border); }
.s3,.c2 { color: var(--muted); border-color: var(--border); text-decoration: line-through; }
.chip.ko { background: var(--danger); color: #fff; border-color: var(--danger); }
input, select, textarea { min-width: 0; max-width: 100%; padding: 11px 13px; border: 1px solid var(--border); border-radius: 6px; outline: 0; background: var(--surface); color: var(--text); transition: border-color .15s, box-shadow .15s; }
input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 16%, transparent); }
input::placeholder, textarea::placeholder { color: var(--muted); opacity: .8; }
.bar { display: flex; align-items: center; gap: 9px; min-width: 0; margin-bottom: 12px; }
.bar input { flex: 1 1 auto; }
.btn, .ghost, .mini { display: inline-flex; align-items: center; justify-content: center; gap: 7px; border: 1px solid transparent; border-radius: 6px; cursor: pointer; font: 700 0.86rem "Archivo", system-ui, sans-serif; text-decoration: none; transition: transform .15s, filter .15s, background .15s; }
.btn { padding: 11px 16px; background: var(--accent); color: var(--accent-contrast); }
.btn.inv { background: var(--accent-contrast); color: var(--accent); border-color: var(--accent-contrast); }
.ghost { padding: 10px 14px; border-color: var(--border); background: var(--surface); color: var(--text); }
.mini { padding: 5px 9px; border-color: var(--border); background: transparent; color: var(--text); font-size: .8rem; }
.btn:hover, .ghost:hover, .mini:hover { filter: brightness(.95); }
.btn:active, .ghost:active, .mini:active { transform: translateY(0); }
button:disabled { opacity: .55; cursor: not-allowed; transform: none !important; }
.chips { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 8px; }
.chipb { padding: 7px 12px; border: 1px solid var(--border); border-radius: 5px; background: transparent; color: var(--muted); cursor: pointer; font: 600 0.83rem "Archivo", system-ui, sans-serif; }
.chipb.on { border-color: var(--text); background: var(--text); color: var(--bg); }
.prio { flex: 0 0 6px; width: 6px; height: 36px; border-radius: 6px; background: var(--border); }
.p0 { background: var(--accent); } .p1 { background: var(--success); }
dl { display: grid; grid-template-columns: minmax(0, auto) minmax(0, 1fr); gap: 5px 12px; margin: 12px 0 0; font-size: .85rem; }
dt { color: var(--muted); font: 500 0.83rem "Archivo", system-ui, sans-serif; }
dd { margin: 0; text-align: right; font-weight: 600; overflow-wrap: anywhere; }
.barrow { display: grid; grid-template-columns: minmax(80px, 120px) minmax(40px, 1fr) 58px; align-items: center; gap: 10px; margin: 9px 0; font-size: .84rem; }
.barrow i { display: block; height: 9px; overflow: hidden; border-radius: 99px; background: var(--surface-soft); }
.barrow u { display: block; height: 100%; border-radius: inherit; background: var(--accent); }
.barrow b { text-align: right; font-weight: 600; }
.empty { margin: 12px 0; color: var(--muted); }
label { display: block; margin: 0 0 10px; color: var(--muted); font: 600 0.82rem "Archivo", system-ui, sans-serif; }
label input, label select, label textarea, textarea { display: block; width: 100%; margin-top: 5px; font: 400 15px "Archivo", system-ui, sans-serif; letter-spacing: 0; text-transform: none; }
.acts { display: flex; flex-wrap: wrap; gap: 9px; margin-top: 15px; }
.gal { display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 10px; margin-top: 14px; }
.cap { position: relative; display: block; aspect-ratio: 16/9; overflow: hidden; border-radius: 6px; background: var(--surface-soft); cursor: pointer; }
.cap img { display: block; width: 100%; height: 100%; object-fit: cover; }
.cap .vid { display: grid; width: 100%; height: 100%; place-items: center; background: var(--text); color: var(--bg); font-size: 1.6rem; }
.cap span { position: absolute; right: 0; bottom: 0; left: 0; overflow: hidden; padding: 5px 7px; background: #000a; color: #fff; font: 500 0.78rem "Archivo", system-ui, sans-serif; text-overflow: ellipsis; white-space: nowrap; }
a.cap { text-decoration: none; }
.lk { display: inline-flex; align-items: center; gap: 3px; }
a { color: var(--accent); }
img.tile { object-fit: cover; }
.who { display: flex; align-items: center; gap: 14px; margin-bottom: 16px; }
.who img { width: 72px; height: 72px; border-radius: 50%; object-fit: cover; }
.who h3 { margin: 0; font: 800 1.8rem/1 "Archivo", sans-serif; letter-spacing: -.035em; }
.pb { width: 80px; height: 8px; overflow: hidden; border-radius: 99px; background: var(--surface-soft); }
.pb u { display: block; height: 100%; background: var(--accent); }
pre.raw { max-height: 320px; overflow: auto; padding: 12px; border: 1px solid var(--border); border-radius: 6px; background: var(--surface-soft); font: 400 .75rem ui-monospace, Consolas, monospace; white-space: pre-wrap; word-break: break-all; }
dialog { width: min(520px, calc(100% - 28px)); max-height: calc(100% - 32px); padding: 22px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); }
dialog.wide { width: min(960px, calc(100% - 28px)); }
dialog::backdrop { background: #000000a0; }
dialog h3 { margin: 0 0 14px; font: 800 1.45rem "Archivo", sans-serif; letter-spacing: -.025em; }
footer { margin-top: 28px; }
.settings-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-top: 24px; }
.theme-picker { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
.settings-label { margin-right: 3px; color: var(--muted); font: 600 0.82rem "Archivo", system-ui, sans-serif; }
.theme-choice[aria-pressed="true"] { border-color: var(--accent); background: var(--accent); color: var(--accent-contrast); }
#authGate { position: fixed; inset: 0; z-index: 9999; display: flex; align-items: center; justify-content: center; padding: 22px; background: var(--bg); }
#authForm { width: min(440px, 100%); padding: clamp(22px, 5vw, 34px); border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }
#authForm .auth-brand { margin-bottom: 8px; font: 800 2.35rem/1 "Archivo", system-ui; letter-spacing: -.06em; }
#authForm input { width: 100%; margin: 7px 0 15px; padding: 13px 14px; }
#authForm .btn, #authForm .ghost { width: 100%; min-height: 46px; }
#authSwitch { margin-top: 9px; }
#mainApp { visibility: hidden; }
#mainApp > section { min-width: 0; }
button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline: 3px solid var(--success); outline-offset: 2px; }
@media (min-width: 1000px) {
  main { display: grid; grid-template-columns: 238px minmax(0, 1fr); column-gap: 34px; align-items: start; }
  header { grid-column: 1 / -1; }
  nav { position: sticky; top: 20px; flex-direction: column; gap: 5px; overflow: visible; margin: 0; padding: 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); }
  nav button { width: 100%; padding: 12px 13px; border: 0; border-radius: 6px; text-align: left; }
  nav button.on { border: 0; background: color-mix(in srgb, var(--accent) 10%, transparent); }
  #app { grid-column: 2; grid-row: 2; }
  #mainApp > section, #mainApp > footer { grid-column: 2; }
}
@media (min-width: 700px) and (max-width: 999px) {
  main { width: min(100% - 40px, 1050px); padding-top: 24px; }
  nav { flex-wrap: wrap; }
}
@media (max-width: 699px) {
  main { width: 100%; padding: 16px 14px calc(100px + env(safe-area-inset-bottom, 0px)); }
  header { align-items: center; padding-bottom: 14px; margin-bottom: 14px; }
  .mark { font-size: clamp(1.6rem, 7vw, 2rem); }
  .date { max-width: 46%; font-size: .62rem; }
  nav { position: fixed; right: 0; bottom: 0; left: 0; z-index: 100; display: flex; gap: 0; margin: 0; padding: 5px 4px env(safe-area-inset-bottom, 0px); border: 0; border-top: 1px solid var(--border); background: var(--surface); }
  nav button { flex: 1 1 0; min-width: 0; padding: 11px 5px 9px; border: 0; border-top: 3px solid transparent; border-radius: 0; font-size: .7rem; text-align: center; white-space: normal; }
  nav button.on { border: 0; border-top: 3px solid var(--accent); border-radius: 0; }
  .grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 9px; }
  .stat { padding: 10px 0 0; }
  .stat b { font-size: 1.7rem; }
  .grid2, .cols { grid-template-columns: minmax(0, 1fr); gap: 12px; }
  .bar { flex-wrap: wrap; }
  .bar input { flex: 1 1 100%; width: 100%; }
  .bar > * { max-width: 100%; }
  .row { padding: 12px 2px; }
  .row .end .stars, .hm { display: none; }
  .end { gap: 6px; }
  .hero h3 { font-size: 1.9rem; }
  .barrow { grid-template-columns: minmax(70px, 90px) minmax(30px, 1fr) 48px; gap: 7px; }
  .spec, .ncard { padding: 14px; }
  .who { align-items: flex-start; }
  .who h3 { font-size: 1.5rem; overflow-wrap: anywhere; }
  .acts { flex-wrap: wrap; }
  .btn, .ghost { min-height: 42px; padding: 11px 13px; }
  dialog, dialog.wide { width: 100%; max-width: none; max-height: 92%; margin: auto 0 0; padding: 20px 16px calc(20px + env(safe-area-inset-bottom, 0px)); border-radius: 8px 8px 0 0; }
  #mainApp > section { margin-top: 16px !important; padding: 14px !important; }
  .settings-bar { justify-content: space-between; margin-bottom: 8px; }
}
@media (max-width: 380px) {
  main { padding-right: 11px; padding-left: 11px; }
  .stat { padding: 10px 0 0; }
  .stat b { font-size: 1.5rem; }
  nav button { font-size: .66rem; }
  .tile { flex-basis: 36px; width: 36px; height: 36px; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition-duration: .01ms !important; animation-duration: .01ms !important; }
}
</style>
</head>
<body>
<div id="authGate">
 <form id="authForm">
  <div class="auth-brand">GamingHub</div>
  <p class="meta" id="authMessage">Connecte-toi ou crée ton compte personnel.</p>
  <label for="authUsername">Identifiant</label><input id="authUsername" autocomplete="username" required minlength="3" maxlength="30">
  <label for="authPassword">Mot de passe</label><input id="authPassword" type="password" autocomplete="current-password" required minlength="10">
  <button class="btn" id="authSubmit" type="submit">Se connecter</button>
  <button class="ghost" id="authSwitch" type="button">Créer un compte</button>
 </form>
</div>
<main id="mainApp" style="visibility:hidden">
<header><div class="mark">Gaming<br>Hub</div><div class="date" id="today"></div></header>
<nav id="nav"></nav>
<div id="app"></div>
<section style="margin:20px 0;padding:16px;border:1px solid var(--ln);border-radius:14px;background:var(--card)">
 <div style="display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap"><b>Mon compte : <span id="accountName"></span></b><button class="ghost" id="logoutBtn" type="button">Déconnexion</button></div>
 <p class="meta">Chaque compte utilise sa propre clé OpenXBL. Elle est chiffrée dans la base de données et n’est jamais partagée avec les autres comptes.</p>
 <div class="bar"><input id="xblKeyInput" type="password" autocomplete="off" placeholder="Ta clé API OpenXBL" style="flex:1;min-width:220px"><button class="btn" id="saveXblKey" type="button">Enregistrer la clé</button></div><p class="meta" id="xblKeyStatus"></p>
</section>
<footer class="settings-bar">
<div class="theme-picker" role="group" aria-label="Choisir le thème">
<span class="settings-label">Apparence</span>
<button class="ghost theme-choice" data-a="theme-set" data-v="light" type="button" aria-pressed="true">Clair</button>
<button class="ghost theme-choice" data-a="theme-set" data-v="dark" type="button" aria-pressed="false">Sombre</button>
</div>
<button class="ghost" data-a="accent" type="button">Couleur</button>
</footer>
</main>
<dialog id="dlg"></dialog>
<script>
var K="gaming-v2",MODELS=["Xbox One X","Xbox Series X","Xbox Series S","Xbox One S","Xbox One","PlayStation 5","PlayStation 4","Switch","PC","Autre"];
var ST_G=["À jouer","En cours","Terminé","Abandonné","En pause"],FMT=["Numérique","Physique","Game Pass"],PR=["Haute","Moyenne","Basse"],ST_C=["Possédée","Prévue","Vendue"];
var CATS=[
{k:"Console",tip:"La Series X est la grosse étape : chargements plus courts, 4K fluide, et ta bibliothèque One X reste compatible."},
{k:"Casque",tip:"Un bon casque avec micro change l’immersion et le vocal plus que presque tout le reste."},
{k:"Stockage",tip:"Un SSD ou la carte d’extension évite de désinstaller. Sur Series X, les jeux Series demandent le disque interne ou la carte d’extension officielle."},
{k:"Manette",tip:"Une seconde manette sert pour le jeu à deux, une manette élite pour le confort."},
{k:"Charge manette",tip:"Une station de charge ou une batterie rechargeable évite de racheter des piles."},
{k:"Écran / TV",tip:"Un écran 4K avec HDMI 2.1 et 120 Hz exploite pleinement la Series X."},
{k:"Réseau",tip:"Un câble Ethernet stabilise le jeu en ligne et accélère les téléchargements."}];
var TABS=[["home","Accueil"],["games","Mes jeux"],["consoles","Consoles"],["wish","Wishlist"],["gear","Matériel"],["next","Objectifs"],["perf","Performances"],["stats","Statistiques"],["xbox","Xbox Live"],["net","Réseau"]];
var LIST={console:"consoles",game:"games",wish:"wish",gear:"gear",perf:"perf",link:"links",sub:"subs",ag:"agenda",card:"cards",ps:"ps"};
var S={tab:"home",consoles:[],games:[],wish:[],gear:[],perf:[],fs:"Tous",q:"",sort:"recent"},ED=null;
var $=function(s){return document.querySelector(s)};
var esc=function(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})};
var uid=function(){return Date.now().toString(36)+Math.random().toString(36).slice(2,6)};
var has=function(v){return v!==""&&v!=null};
var sum=function(a){return a.reduce(function(t,x){return t+(Number(x)||0)},0)};
var eur=function(n){return has(n)?Number(n).toLocaleString("fr-FR")+" €":"—"};
var O=function(a){return a.map(function(x){return typeof x==="string"?[x,x]:x})};
var cl=function(c){return c.model+(c.name?", "+c.name:"")};
function cname(id){var c=S.consoles.filter(function(c){return c.id===id})[0];return c?cl(c):""}
function consOpts(first){return O(first).concat(S.consoles.filter(function(c){return c.st!=="Vendue"}).map(function(c){return[c.id,cl(c)]}))}
function dataObj(){return{consoles:S.consoles,games:S.games,wish:S.wish,gear:S.gear,perf:S.perf,ign:S.ign,links:S.links,lastRef:S.lastRef,budget:S.budget,subs:S.subs,agenda:S.agenda,chal:S.chal,hist:S.hist,wlim:S.wlim,mbps:S.mbps,gsgoal:S.gsgoal,cards:S.cards,ps:S.ps,trash:S.trash,mig:S.mig}}
function apply(d){S.consoles=d.consoles||[];S.games=d.games||[];S.gear=d.gear||[];S.perf=d.perf||[];S.ign=d.ign||[];S.links=d.links||[];S.lastRef=d.lastRef||0;S.budget=d.budget||0;S.subs=d.subs||[];S.agenda=d.agenda||[];S.chal=d.chal||null;S.hist=d.hist||[];S.wlim=d.wlim||0;S.mbps=d.mbps||0;S.gsgoal=d.gsgoal||0;S.cards=d.cards||[];S.ps=d.ps||[];S.trash=d.trash||[];S.mig=d.mig||{};S.wish=(d.wish||[]).map(function(w){return w.tgt===undefined?Object.assign({},w,{tgt:w.p?Number(w.p):"",cur:"",prio:"Moyenne"}):w})}
function ownedGear(){return S.gear.filter(function(g){return g.st!=="Souhaité"})}
function hasCat(k){return k==="Console"?S.consoles.some(function(c){return c.st==="Possédée"&&/series\s*x/i.test(c.model)}):ownedGear().some(function(g){return g.cat===k})}
function steps(){return CATS.filter(function(c){return !hasCat(c.k)})}
var hitP=function(w){return has(w.cur)&&has(w.tgt)&&Number(w.cur)<=Number(w.tgt)};

function spec(k){
if(k==="console")return{t:"Console",f:[["model","Modèle","sel",O(MODELS)],["name","Surnom (optionnel)","txt"],["st","Statut","sel",O(ST_C)],["price","Prix (€)","num"],["date","Date d’achat","date"],["gb","Stockage (Go)","num"],["note","Notes","txt"]]};
if(k==="game")return{t:"Jeu",f:[["t","Titre","txt"],["con","Console","sel",consOpts([["","—"]])],["fmt","Format","sel",O(FMT)],["st","Statut","sel",O(ST_G)],["stars","Note","sel",O([["0","Pas noté"],["1","★"],["2","★★"],["3","★★★"],["4","★★★★"],["5","★★★★★"]])],["h","Heures jouées","num"],["price","Prix payé (€)","num"],["note","Notes","txt"],["genre","Genre","sel",O([["","—"]].concat(GENRES))],["go","Taille (Go)","num"],["inst","Installé sur la console ?","sel",O([["","Non"],["1","Oui"]])],["mode","Mode","sel",O([["","—"],"Solo","Coop","Multijoueur"])],["dur","Durée","sel",O([["","—"],"Court","Moyen","Long"])],["sold","Prix de revente (€)","num"],["tags","Tags (séparés par des virgules)","txt"],["loan","Prêté à","txt"],["saga","Saga / série","txt"],["dlc","DLC / édition","txt"],["q","Dans la file « à jouer ensuite » ?","sel",O([["","Non"],["1","Oui"]])]]};
if(k==="wish")return{t:"Wishlist",f:[["t","Jeu","txt"],["con","Console","sel",consOpts([["","—"]])],["prio","Priorité","sel",O(PR)],["tgt","Prix cible (€)","num"],["cur","Prix actuel (€)","num"],["url","Lien (optionnel)","url"],["date","Date de sortie (optionnel)","date"],["why","Pourquoi je le veux","txt"]]};
if(k==="card")return{t:"Carte cadeau",f:[["name","Nom (Xbox, PSN, Amazon…)","txt"],["bal","Solde (€)","num"],["exp","Expire le","date"]]};
if(k==="ps")return{t:"Pseudo",f:[["name","Plateforme","txt"],["tag","Pseudo","txt"]]};
if(k==="ag")return{t:"Agenda",f:[["t","Titre","txt"],["date","Date","date"],["type","Type","sel",O(["Rappel","Soirée jeu","Entretien","Soldes","Anniversaire","Autre"])],["rep","Répéter tous les (mois)","num"],["note","Détails","txt"]]};
if(k==="sub")return{t:"Abonnement",f:[["name","Nom (Game Pass, PS Plus…)","txt"],["price","Prix par mois (€)","num"],["next","Prochain paiement","date"]]};
if(k==="link")return{t:"Lien rapide",f:[["t","Nom","txt"],["url","Adresse (https://…)","url"]]};
if(k==="perf")return{t:"Relevé perf",f:[["t","Jeu","txt"],["con","Console","sel",consOpts([["","—"]])],["fps","FPS observés","num"],["res","Résolution","sel",O(["4K","1440p","1080p","Autre"])],["mode","Mode","sel",O(["Qualité","Performance","Standard"])],["note","Note","txt"]]};
return{t:"Matériel",f:[["name","Nom","txt"],["cat","Catégorie","sel",O(CATS.map(function(c){return c.k}).concat(["Autre"]))],["st","Statut","sel",O(["Possédé","Souhaité"])],["con","Pour la console","sel",consOpts([["","Toutes"]])],["price","Prix (€)","num"],["warr","Fin de garantie","date"],["loc","Rangé où ?","txt"],["sn","N° de série","txt"]]};
}
function openForm(kind,id){
var sp=spec(kind),it=id?S[LIST[kind]].filter(function(x){return x.id===id})[0]||{}:{};ED={kind:kind,id:id||null};
var h='<h3>'+(id?"Modifier":"Ajouter")+', '+sp.t+'</h3>';
sp.f.forEach(function(f){var v=it[f[0]];
h+='<label>'+f[1]+(f[2]==="sel"?'<select id="f_'+f[0]+'">'+f[3].map(function(o){return'<option value="'+esc(o[0])+'"'+(String(v==null?"":v)===String(o[0])?" selected":"")+'>'+esc(o[1])+'</option>'}).join("")+'</select>':'<input id="f_'+f[0]+'" type="'+(f[2]==="num"?"number":f[2]==="date"?"date":f[2]==="url"?"url":"text")+'" value="'+esc(v)+'"'+(f[2]==="num"?' min="0" step="any" inputmode="decimal"':'')+'>')+'</label>'});
h+='<div class="acts">'+(id?'<button class="ghost" data-a="del">Supprimer</button>':'')+'<span style="flex:1"></span><button class="ghost" data-a="close">Annuler</button><button class="btn" data-a="save">Enregistrer</button></div>';
$("#dlg").innerHTML=h;$("#dlg").showModal();
}
function saveForm(){
var sp=spec(ED.kind),o={};
sp.f.forEach(function(f){var e=$("#f_"+f[0]).value;o[f[0]]=f[2]==="num"?(e===""?"":Number(e)):e});
var first=sp.f[0][0];if(!String(o[first]).trim()){$("#f_"+first).focus();return}
var L=S[LIST[ED.kind]];
if(ED.id){L.forEach(function(x,i){if(x.id===ED.id){var m=Object.assign({},x,o);if(ED.kind==="game"){if(m.st==="Terminé"&&!m.fin)m.fin=Date.now();if(m.q==="1"&&!m.qn)m.qn=Date.now();if(m.q!=="1")delete m.qn}L[i]=m}})}else{o.id=uid();o.ts=Date.now();if(o.q==="1")o.qn=Date.now();L.unshift(o)}
persist();$("#dlg").close();render();
}
function openData(){
$("#dlg").innerHTML='<h3>Sauvegarde</h3><p class="meta">Copie ce texte pour sauvegarder. Pour restaurer, colle une sauvegarde puis importe.</p><textarea id="dt" rows="8">'+esc(JSON.stringify(dataObj()))+'</textarea><div class="acts"><button class="ghost" data-a="copy">Copier</button><span style="flex:1"></span><button class="ghost" data-a="close">Fermer</button><button class="btn" data-a="imp">Importer</button></div>';
$("#dlg").showModal();
}

function tile(t){var h=0;for(var i=0;i<t.length;i++)h=(h*31+t.charCodeAt(i))%360;return'<div class="tile" style="background:hsl('+h+' 38% 40%)">'+esc(t.trim().slice(0,2).toUpperCase())+'</div>'}
function gameRow(g){
var meta=[cname(g.con),g.fmt,has(g.price)?eur(g.price):"",g.xb&&g.xb.at?g.xb.a+"/"+g.xb.at+" succès, "+g.xb.pct+"%":"",g.note||"",g.tags||"",g.loan?"prêté à "+g.loan:"",Number(g.price)&&Number(g.h)>=1?(Number(g.price)/Number(g.h)).toFixed(1)+" €/h":"",g.xb&&g.xb.pct>=5&&g.xb.pct<100&&Number(g.h)>=2?"~"+Math.round(g.h/(g.xb.pct/100)-g.h)+" h restantes":"",S.mbps&&Number(g.go)&&g.inst!=="1"?"≈ "+dlt(g)+" à télécharger":""].filter(Boolean).map(esc).join(", ");
return'<div class="row" data-a="edit" data-k="game" data-id="'+g.id+'">'+gtile(g)+'<div class="mid"><b>'+esc(g.t)+'</b><span class="meta">'+meta+'</span></div><div class="end">'+(Number(g.stars)?'<span class="stars">'+"★".repeat(Number(g.stars))+'</span>':'')+(g.h?'<span class="meta hm">'+g.h+' h</span>':'')+(g.st==="En cours"?'<button class="mini" data-a="h" data-id="'+g.id+'">+1 h</button>':'')+'<span class="chip s'+ST_G.indexOf(g.st)+'">'+esc(g.st)+'</span></div></div>';
}
function wishRow(w){
var p=[cname(w.con)];if(has(w.tgt))p.push("cible "+eur(w.tgt));if(w.why)p.push(w.why);if(has(w.cur))p.push("actuel "+eur(w.cur));if(w.date){var dd=Math.ceil((new Date(w.date)-Date.now())/864e5);p.push(dd>0?"sortie dans "+dd+" j":dd===0?"sortie aujourd’hui":"sorti")}if(w.hist&&w.hist.length>1)p.push("min "+eur(Math.min.apply(null,w.hist.map(function(h){return h.p}))));
return'<div class="row" data-a="edit" data-k="wish" data-id="'+w.id+'"><div class="prio p'+Math.max(0,PR.indexOf(w.prio))+'"></div>'+(w.img?'<img class="tile" src="'+esc(w.img)+'" alt="">':'')+'<div class="mid"><b>'+esc(w.t)+'</b><span class="meta">'+p.filter(Boolean).map(esc).join(", ")+'</span></div><div class="end">'+spk(w.hist)+dropChip(w)+(hitP(w)?'<span class="chip hit">Prix atteint</span>':'')+(/^https?:/i.test(w.url||"")?'<a data-a="none" class="meta" href="'+esc(w.url)+'" target="_blank" rel="noopener">Voir</a>':'')+'<button class="mini" data-a="bought" data-id="'+w.id+'">Acheté</button></div></div>';
}
function gearRow(g){
return'<div class="row" data-a="edit" data-k="gear" data-id="'+g.id+'"><div class="tile sq">'+esc(g.cat.slice(0,3).toUpperCase())+'</div><div class="mid"><b>'+esc(g.name)+'</b><span class="meta">'+esc(g.cat+(g.con?", "+cname(g.con):"")+(g.loc?", "+g.loc:"")+(g.sn?", S/N "+g.sn:"")+(g.warr?", garantie "+(dleft(g.warr)<0?"expirée":"encore "+dleft(g.warr)+" j"):""))+'</span></div><div class="end"><span class="meta">'+eur(g.price)+'</span></div></div>';
}
function nextCard(){
if(!S.consoles.length&&!S.gear.length)return'<div class="hero"><p style="margin-top:8px">Ajoute ta console et ton matériel pour recevoir une recommandation.</p><button class="btn inv" data-a="add" data-k="console">Ajouter ma console</button></div>';
var st=steps();
if(!st.length)return'<div class="hero"><h3>Setup complet</h3><p>Rien à ajouter pour l’instant.</p></div>';
var n=st[0],ex=n.k==="Console"?S.consoles.filter(function(c){return c.st==="Prévue"}).map(function(c){return"Prévue : "+cl(c)+(has(c.price)?" ("+eur(c.price)+")":"")}):S.gear.filter(function(g){return g.st==="Souhaité"&&g.cat===n.k}).map(function(g){return"Dans ta liste : "+g.name+(has(g.price)?" ("+eur(g.price)+")":"")});
return'<div class="hero"><h3>'+n.k+'</h3><p>'+esc(n.tip)+'</p>'+ex.map(function(e){return'<div class="note">'+esc(e)+'</div>'}).join("")+'</div>';
}
function gameList(){
var l=S.games.filter(function(g){return(S.fs==="Tous"||g.st===S.fs)&&(!S.q||(g.t+" "+(g.tags||"")+" "+(g.saga||"")).toLowerCase().indexOf(S.q.toLowerCase())>=0)}),so=S.sort;
l=l.slice().sort(function(a,b){return so==="titre"?a.t.localeCompare(b.t):so==="note"?(Number(b.stars)||0)-(Number(a.stars)||0):so==="heures"?(Number(b.h)||0)-(Number(a.h)||0):(b.ts||0)-(a.ts||0)});
return!l.length?'<p class="empty">Aucun jeu ici.</p>':S.gv?'<div class="gal">'+l.map(function(g){return'<div class="cap" data-a="edit" data-k="game" data-id="'+g.id+'">'+(g.xb&&g.xb.img?'<img src="'+esc(g.xb.img)+'" alt="" loading="lazy">':'<div class="vid" style="font-size:1.2rem">'+esc(String(g.t).slice(0,2).toUpperCase())+'</div>')+'<span>'+esc(g.t)+'</span></div>'}).join("")+'</div>':l.map(gameRow).join("");
}
function vHome(){
var spent=sum(S.consoles.filter(function(c){return c.st!=="Prévue"}).map(function(c){return c.price}))+sum(S.games.map(function(g){return g.price}))+sum(ownedGear().map(function(g){return g.price}));
var h='<div class="grid">'+[[S.consoles.filter(function(c){return c.st==="Possédée"}).length,"consoles"],[S.games.length,"jeux"],[sum(S.games.map(function(g){return g.h})),"heures"],[sum(S.games.map(function(g){return g.xb&&g.xb.gs})),"gamerscore"],[eur(spent),"dépensé"]].map(function(x){return'<div class="stat"><b>'+x[0]+'</b><span>'+x[1]+'</span></div>'}).join("")+'</div>'+nextCard()+homeExtra();
var cur=S.games.filter(function(g){return g.st==="En cours"}).slice(0,4),hit=S.wish.filter(hitP);
h+='<div class="cols"><div><h2>En cours</h2>'+(cur.length?cur.map(gameRow).join(""):'<p class="empty">Rien en cours pour l’instant.</p>')+'</div>';
var fin=S.games.filter(function(g){return g.xb&&g.xb.pct>=50&&g.xb.pct<100}).sort(function(a,b){return b.xb.pct-a.xb.pct}).slice(0,5);h+='<div><h2>Prix atteints</h2>'+(hit.length?hit.map(wishRow).join(""):'<p class="empty">Aucun jeu de ta wishlist n’a atteint son prix cible.</p>')+'</div><div><h2>À finir (succès)</h2>'+(fin.length?fin.map(gameRow).join(""):'<p class="empty">Lance « Sync Xbox » dans Jeux pour voir tes jeux presque finis.</p>')+'</div></div>';
return h;
}
var GENRES=["Action","Aventure","RPG","FPS","Course","Sport","Stratégie","Plateforme","Combat","Simulation","Horreur","Puzzle","Autre"];
function dleft(x){return x?Math.ceil((new Date(x)-Date.now())/864e5):null}
function subRows(){return S.subs.length?S.subs.slice().sort(function(a,b){return String(a.next||"9").localeCompare(String(b.next||"9"))}).map(function(x){var d=dleft(x.next);return'<div class="row" data-a="edit" data-k="sub" data-id="'+x.id+'"><div class="tile sq">'+esc(String(x.name).slice(0,3).toUpperCase())+'</div><div class="mid"><b>'+esc(x.name)+'</b><span class="meta">'+(d==null?"":d<0?"échéance dépassée":d===0?"paiement aujourd’hui":"prochain paiement dans "+d+" j")+'</span></div><div class="end"><b>'+eur(x.price)+'</b></div></div>'}).join(""):'<p class="empty">Aucun abonnement.</p>'}
function subLine(){if(!S.subs.length)return"";var t=sum(S.subs.map(function(x){return x.price})),n=S.subs.filter(function(x){return x.next}).sort(function(a,b){return a.next<b.next?-1:1})[0],d=n?dleft(n.next):null;return'<p class="meta" style="margin-top:8px'+(d!=null&&d<=3?";color:#c0392b;font-weight:700":"")+'">Abonnements : '+eur(t)+' / mois'+(n?', prochain : '+esc(n.name)+(d<0?" (échéance dépassée)":" dans "+d+" j"):"")+'</p>'}
function cleanList(){var l=S.games.filter(function(g){return g.inst==="1"&&Number(g.go)}).sort(function(a,b){return Number(b.go)/((Number(b.h)||0)+1)-Number(a.go)/((Number(a.h)||0)+1)}).slice(0,6);
if(!l.length)return'<h2>Quoi désinstaller ?</h2><p class="empty">Marque des jeux « Installé » avec leur taille en Go (dans la fiche du jeu) pour avoir des conseils.</p>';
return'<h2>Quoi désinstaller ?</h2><p class="meta">Les plus gros et les moins joués d’abord.</p>'+l.map(function(g){return'<div class="row" data-a="edit" data-k="game" data-id="'+g.id+'">'+gtile(g)+'<div class="mid"><b>'+esc(g.t)+'</b><span class="meta">'+(Number(g.h)||0)+' h jouées'+(cname(g.con)?", "+esc(cname(g.con)):"")+'</span></div><div class="end"><b>'+g.go+' Go</b></div></div>'}).join("")}
function opts(first,a){return'<option value="">'+first+'</option>'+a.map(function(x){return'<option>'+esc(x)+'</option>'}).join("")}
function pickBar(){return'<div class="bar" style="margin-top:14px"><select id="pm">'+opts("Tous modes",["Solo","Coop","Multijoueur"])+'</select><select id="pg">'+opts("Tous genres",GENRES)+'</select><select id="pd">'+opts("Toutes durées",["Court","Moyen","Long"])+'</select><button class="btn" data-a="pick">Quoi jouer ?</button></div><p class="meta" id="pickr"></p>'}
var MEMS=null;
function showMem(){var el=$("#mem");if(!el||!MEMS||!MEMS.length)return;var c=MEMS[Math.floor(Math.random()*MEMS.length)];el.innerHTML='<h2>Souvenir du jour</h2><div class="cap" style="max-width:560px"><img src="'+esc(c.thumb||c.url)+'" alt=""><span>'+esc(c.title)+(c.date?", "+esc(String(c.date).slice(0,10)):"")+'</span></div><div class="bar" style="margin-top:8px"><button class="ghost" data-a="mem">Une autre</button></div>'}
function loadMem(){if(MEMS)return showMem();api("dvr/screenshots").then(function(r){if(!r.ok)return;MEMS=find(r.data,function(o){return o.screenshotId}).map(function(o){return norm(o,"img")}).filter(function(c){return c.url||c.thumb});showMem()})}
function agendaBlock(){var l=S.agenda.filter(function(a){return a.date}).sort(function(a,b){return a.date<b.date?-1:1}).slice(0,5);
return'<h2>Agenda</h2>'+(l.length?l.map(function(a){var d=dleft(a.date);return'<div class="row" data-a="edit" data-k="ag" data-id="'+a.id+'"><div class="mid"><b>'+esc(a.t)+'</b><span class="meta">'+esc(a.type||"")+', '+(d<0?"en retard de "+(-d)+" j":d===0?"aujourd’hui":"dans "+d+" j")+'</span></div><div class="end">'+(Number(a.rep)?'<button class="mini" data-a="agdone" data-id="'+a.id+'">Fait</button>':'')+'</div></div>'}).join(""):'<p class="empty">Rien de prévu (soirée jeu, soldes, entretien…).</p>')+'<div class="bar" style="margin-top:8px"><button class="ghost" data-a="add" data-k="ag">+ Agenda</button></div>'}
function challBlock(){var c=S.chal;if(!c)return'<div class="bar"><button class="ghost" data-a="chal">Challenge backlog</button></div>';var f=S.games.filter(function(g){return g.fin&&g.fin>=c.start}).length,d=dleft(c.date);return'<h2>Challenge backlog</h2>'+br("Jeux terminés",Math.min(100,f/c.n*100),f+" / "+c.n)+'<p class="meta">'+(d<0?"Date dépassée":"Encore "+d+" j")+' <button class="mini" data-a="chal">Modifier</button></p>'}
function lk(x){return x.getFullYear()+"-"+("0"+(x.getMonth()+1)).slice(-2)+"-"+("0"+x.getDate()).slice(-2)}
function loadWeeks(){var el=$("#wk");if(!el)return;fetch("/api/playtime").then(function(r){return r.json()}).then(function(d){var days=d.d||{},k=Object.keys(days).sort();if(!k.length){el.innerHTML="";return}
var wk={};k.forEach(function(x){var dt=new Date(x+"T12:00:00"),m=new Date(dt);m.setDate(dt.getDate()-((dt.getDay()+6)%7));var w=lk(m);wk[w]=(wk[w]||0)+days[x]});
var ws=Object.keys(wk).sort().slice(-8),mx=Math.max.apply(null,ws.map(function(w){return wk[w]}));
var st=0,c=new Date();if(!days[lk(c)])c.setDate(c.getDate()-1);while(days[lk(c)]){st++;c.setDate(c.getDate()-1)}
var hr=d.hr||{},per={"Matin":0,"Après-midi":0,"Soirée":0,"Nuit":0};Object.keys(hr).forEach(function(h){var n=+h,p=n>=6&&n<12?"Matin":n>=12&&n<18?"Après-midi":n>=18?"Soirée":"Nuit";per[p]+=hr[h]});
var pm=Math.max.apply(null,[1].concat(Object.keys(per).map(function(p){return per[p]})));
var mo2={};k.forEach(function(x){var m=x.slice(0,7);mo2[m]=(mo2[m]||0)+days[x]});var mk2=Object.keys(mo2).sort().slice(-6),mm2=Math.max.apply(null,mk2.map(function(m){return mo2[m]}));
el.innerHTML='<h2>Heures par semaine</h2>'+ws.map(function(w){return br("Sem. "+w.slice(5),wk[w]/mx*100,Math.round(wk[w]/6)/10+" h")}).join("")+'<p class="meta">Série en cours : '+st+' jour'+(st>1?"s":"")+' d’affilée.</p><h2>Moment de la journée</h2>'+Object.keys(per).map(function(p){return br(p,per[p]/pm*100,Math.round(per[p]/6)/10+" h")}).join("")+'<h2>Heures par mois</h2>'+mk2.map(function(m){return br(m,mo2[m]/mm2*100,Math.round(mo2[m]/6)/10+" h")}).join("")}).catch(function(){})}
function dlt(g){var m=Math.round(Number(g.go)*8000/S.mbps/60);return m<60?m+" min":Math.floor(m/60)+" h "+("0"+m%60).slice(-2)}
function dropChip(w){var h=w.hist||[];if(h.length<2)return"";var a=h[h.length-2].p,b=h[h.length-1].p;return b<a?'<span class="chip s2">▼ '+Math.round((a-b)/a*100)+'%</span>':""}
function dupBanner(){var c={};S.games.forEach(function(g){var k=String(g.t).trim().toLowerCase();c[k]=(c[k]||0)+1});var d=Object.keys(c).filter(function(k){return c[k]>1});return d.length?'<p class="meta" style="color:#c0392b">Doublons possibles : '+d.map(esc).join(", ")+'</p>':""}
function cardSection(){var t=sum(S.cards.map(function(c){return c.bal}));return'<h2>Cartes cadeaux : '+eur(t)+'</h2>'+(S.cards.length?S.cards.map(function(c){var d=dleft(c.exp);return'<div class="row" data-a="edit" data-k="card" data-id="'+c.id+'"><div class="tile sq">'+esc(String(c.name).slice(0,3).toUpperCase())+'</div><div class="mid"><b>'+esc(c.name)+'</b><span class="meta">'+(d==null?"":d<0?"expirée":"expire dans "+d+" j")+'</span></div><div class="end"><b>'+eur(c.bal)+'</b></div></div>'}).join(""):'<p class="empty">Aucune carte.</p>')+'<div class="bar" style="margin-top:8px"><button class="btn" data-a="add" data-k="card">+ Carte</button></div>'}
function psBlock(){return'<h2>Mes pseudos</h2><div class="chips">'+S.ps.map(function(p){return'<span class="lk"><span class="chipb">'+esc(p.name)+' : '+esc(p.tag)+'</span><button class="mini" data-a="edit" data-k="ps" data-id="'+p.id+'">✎</button></span>'}).join("")+'<button class="chipb" data-a="add" data-k="ps">+ Pseudo</button></div>'}
var MIG=["Lister les accessoires à garder (manettes, casque, stockage externe)","Vérifier que tes jeux importants sont compatibles avec la Series X","Prévoir un stockage (SSD ou carte d’extension) si besoin","Sauvegarder tes captures et ta progression","Vérifier que ton écran exploite la Series X (4K, 120 Hz, HDMI 2.1)","Décider : revendre ou garder ton ancienne console"];
function migBlock(){var go=sum(S.games.filter(function(g){return g.inst==="1"}).map(function(g){return g.go}));return'<h2>Plan de migration vers la Series X</h2>'+MIG.map(function(t,i){return'<div class="row" data-a="mig" data-i="'+i+'"><div class="tile sq">'+(S.mig[i]?"✓":"")+'</div><div class="mid"><b'+(S.mig[i]?' style="text-decoration:line-through;opacity:.6"':'')+'>'+esc(t)+'</b></div></div>'}).join("")+'<p class="meta">Tes jeux installés occupent environ '+go+' Go : prévois au moins ça.</p>'}
function queueBlock(){var l=S.games.filter(function(g){return g.q==="1"}).sort(function(a,b){return(a.qn||0)-(b.qn||0)});return'<h2>À jouer ensuite</h2>'+(l.length?l.map(function(g,i){return'<div class="row" style="cursor:default">'+gtile(g)+'<div class="mid"><b>'+(i+1)+'. '+esc(g.t)+'</b></div><div class="end"><button class="mini" data-a="qup" data-id="'+g.id+'">↑</button><button class="mini" data-a="qdn" data-id="'+g.id+'">↓</button><button class="mini" data-a="qrm" data-id="'+g.id+'">✕</button></div></div>'}).join(""):'<p class="empty">Coche « file à jouer ensuite » dans la fiche d’un jeu.</p>')}
function gsBlock(){var t=sum(S.games.map(function(g){return g.xb&&g.xb.gs}));if(!t&&!S.gsgoal)return"";return'<h2>Gamerscore</h2>'+(S.gsgoal?br("Objectif",Math.min(100,t/S.gsgoal*100),t+" / "+S.gsgoal):'<p class="meta">'+t+' G</p>')+(S.hist.length>1?'<div style="margin:6px 0">'+spk(S.hist)+'<span class="meta"> évolution</span></div>':'')}
function ago(){var n=Date.now(),a=[];["games","wish","gear"].forEach(function(k){S[k].forEach(function(x){var d=(n-(x.ts||0))/864e5;if(d>=358&&d<=372)a.push(x.t||x.name)})});return a.length?'<h2>Il y a un an</h2><p class="meta">Ajouté à cette période : '+a.map(esc).join(", ")+'</p>':""}
function monthSpend(){var k=new Date().toISOString().slice(0,7),t=0,ad=function(ts,p){var d=new Date(ts||0);if(Number(p)&&!isNaN(d)&&d.toISOString().slice(0,7)===k)t+=Number(p)};
S.consoles.filter(function(c){return c.st!=="Prévue"}).forEach(function(c){ad(c.date||c.ts,c.price)});S.games.forEach(function(g){ad(g.ts,g.price)});ownedGear().forEach(function(g){ad(g.ts,g.price)});return t}
function homeExtra(){
var up=S.wish.filter(function(w){return w.date&&new Date(w.date)>=Date.now()-864e5}).sort(function(a,b){return a.date<b.date?-1:1}).slice(0,3),ms=monthSpend(),
bd=S.budget?br("Ce mois",Math.min(100,ms/S.budget*100),eur(ms)+" / "+eur(S.budget))+(ms>S.budget?'<p class="meta" style="color:#c0392b">Budget dépassé de '+eur(ms-S.budget)+'</p>':''):'';
var ln=S.links.filter(function(l){return /^https?:/i.test(l.url||"")}).map(function(l){return'<span class="lk"><a class="chipb" data-a="none" href="'+esc(l.url)+'" target="_blank" rel="noopener">'+esc(l.t)+'</a><button class="mini" data-a="edit" data-k="link" data-id="'+l.id+'">✎</button></span>'}).join("");
return'<input id="gs" placeholder="Rechercher partout ( / )" style="width:100%;margin-top:14px"><div id="gres"></div><div id="now" style="margin-top:12px"></div>'+pickBar()+'<div class="chips">'+ln+'<button class="chipb" data-a="add" data-k="link">+ Lien</button></div><div id="mem"></div><div id="epic"></div>'+(up.length?'<h2>Prochaines sorties</h2>'+up.map(wishRow).join(""):"")+'<h2>Budget</h2>'+bd+subLine()+'<div class="bar"><button class="ghost" data-a="bud">Budget mensuel</button><button class="ghost" data-a="wl">Limite d’heures</button><button class="ghost" data-a="gsg">Objectif gamerscore</button></div><div id="wlim"></div>'+gsBlock()+queueBlock()+agendaBlock()+challBlock()+ago()}
function loadEpic(){var el=$("#epic");if(!el)return;fetch("/api/epic").then(function(r){return r.json()}).then(function(d){if(!d.games||!d.games.length)return;
var dt=function(x){return x?new Date(x).toLocaleDateString("fr-FR",{day:"numeric",month:"short"}):""};
el.innerHTML='<h2>Gratuit sur Epic</h2><div class="gal">'+d.games.map(function(g){return'<a class="cap" data-a="none" href="'+esc(g.url)+'" target="_blank" rel="noopener">'+(g.image?'<img src="'+esc(g.image)+'" alt="" loading="lazy">':'')+'<span>'+(g.state==="now"?"Gratuit jusqu’au "+dt(g.end):"Dès le "+dt(g.start))+', '+esc(g.title)+'</span></a>'}).join("")+'</div>'}).catch(function(){})}
function loadNow(){fetch("/api/playtime").then(function(r){return r.json()}).then(function(d){var ch=false;
Object.keys(d.t||{}).forEach(function(n){var g=S.games.filter(function(x){return String(x.t).toLowerCase()===n.toLowerCase()})[0];if(!g)return;var nv=Math.round(d.t[n]/6)/10,dl=nv-(Number(g.th)||0);if(dl>0){g.h=Math.round(((Number(g.h)||0)+dl)*10)/10;g.th=nv;ch=true}});
if(ch){persist();if(S.tab==="home")draw()}
var wl=$("#wlim");if(wl&&S.wlim){var nw=new Date(),mn=new Date(nw);mn.setDate(nw.getDate()-((nw.getDay()+6)%7));var mk=lk(mn),mins=0;Object.keys(d.d||{}).forEach(function(k){if(k>=mk)mins+=d.d[k]});var hh=Math.round(mins/6)/10;wl.innerHTML=br("Cette semaine",Math.min(100,hh/S.wlim*100),hh+" / "+S.wlim+" h")+(hh>S.wlim?'<p class="meta" style="color:#c0392b">Limite d’heures dépassée</p>':'')}
var el=$("#now");if(el&&d.now)el.innerHTML='<span class="chip s1">En jeu</span> <b>'+esc(d.now)+'</b>'}).catch(function(){})}
function spk(h){if(!h||h.length<2)return"";var v=h.map(function(x){return x.p}),mn=Math.min.apply(null,v),mx=Math.max.apply(null,v),r=mx-mn||1,pts=v.map(function(p,i){return(i/(v.length-1)*60).toFixed(1)+","+(18-(p-mn)/r*16).toFixed(1)}).join(" ");return'<svg width="60" height="20" viewBox="0 0 60 20" style="flex:none"><polyline fill="none" stroke="var(--ac)" stroke-width="2" points="'+pts+'"/></svg>'}
function autoPrices(){if(Date.now()-(S.lastRef||0)<72e6)return;var ws=S.wish.filter(function(w){return w.url}),i=0,nx=function(){var w=ws[i++];if(!w){S.lastRef=Date.now();persist();if(S.tab==="wish"||S.tab==="home")draw();return}
fetch("/api/link",{method:"POST",headers:JH,body:JSON.stringify({url:w.url})}).then(function(r){return r.json()}).then(function(x){if(x.price!=null){w.cur=x.price;w.hist=(w.hist||[]).concat([{t:Date.now(),p:x.price}]).slice(-40)}}).catch(function(){}).then(nx)};if(ws.length)nx()}
function vGames(){
return'<div class="bar"><input id="q" placeholder="Rechercher un jeu" value="'+esc(S.q)+'"><select id="so">'+[["recent","Récents"],["titre","Titre"],["note","Note"],["heures","Heures"]].map(function(o){return'<option value="'+o[0]+'"'+(S.sort===o[0]?" selected":"")+'>'+o[1]+'</option>'}).join("")+'</select><button class="ghost" data-a="gv">Grille</button><button class="ghost" data-a="batch">Liste</button><button class="ghost" data-a="sync">Sync Xbox</button><button class="btn" data-a="add" data-k="game">+ Jeu</button></div>'+dupBanner()+'<div class="chips">'+["Tous"].concat(ST_G).map(function(s){return'<button class="chipb'+(S.fs===s?" on":"")+'" data-a="fs" data-v="'+s+'">'+s+'</button>'}).join("")+'</div><div id="list">'+gameList()+'</div>';
}
function vConsoles(){return vConsoles0()+cleanList()+psBlock()}
function vConsoles0(){
var h='<div class="bar"><span class="meta" style="flex:1">'+S.consoles.length+' enregistrée(s)</span><button class="btn" data-a="add" data-k="console">+ Console</button></div>';
if(!S.consoles.length)return h+'<p class="empty">Ajoute ta Xbox One X, puis ta Series X en « Prévue ».</p>';
return h+'<div class="grid2">'+S.consoles.map(function(c){var gs=S.games.filter(function(g){return g.con===c.id});
return'<div class="spec" data-a="edit" data-k="console" data-id="'+c.id+'"><span class="chip c'+ST_C.indexOf(c.st)+'">'+esc(c.st)+'</span><h3>'+esc(c.model)+'</h3><p class="meta" style="margin:0">'+esc(c.name||"")+'</p><dl><dt>Stockage</dt><dd>'+(c.gb?c.gb+" Go":"—")+'</dd><dt>Prix</dt><dd>'+eur(c.price)+'</dd><dt>Date</dt><dd>'+(c.date?new Date(c.date).toLocaleDateString("fr-FR"):"—")+'</dd><dt>Jeux</dt><dd>'+gs.length+'</dd><dt>Heures</dt><dd>'+sum(gs.map(function(g){return g.h}))+'</dd><dt>Coût total</dt><dd>'+eur((Number(c.price)||0)+sum(gs.map(function(g){return g.price}))+sum(S.gear.filter(function(x){return x.con===c.id&&x.st!=="Souhaité"}).map(function(x){return x.price})))+'</dd><dt>Espace jeux</dt><dd'+(c.gb&&sum(gs.map(function(g){return g.go}))>c.gb?' style="color:#c0392b"':'')+'>'+sum(gs.map(function(g){return g.go}))+(c.gb?' / '+c.gb:'')+' Go</dd></dl>'+(c.note?'<p class="meta">'+esc(c.note)+'</p>':'')+'</div>'}).join("")+'</div>';
}
function vWish(){
var ws=S.wsort||"prio",l=S.wish.slice().sort(function(a,b){return ws==="prix"?(Number(a.cur)||1e9)-(Number(b.cur)||1e9):ws==="date"?String(a.date||"9").localeCompare(String(b.date||"9")):ws==="recent"?(b.ts||0)-(a.ts||0):PR.indexOf(a.prio)-PR.indexOf(b.prio)||(b.ts||0)-(a.ts||0)});
return'<div class="bar"><input id="wl" placeholder="Colle un lien produit (Amazon, Micromania, Xbox Store, Instant Gaming…)"><button class="btn" data-a="wlink">Ajouter</button><button class="ghost" data-a="wref">Actualiser les prix</button></div><p class="meta" id="wmsg"></p><div class="bar"><span class="meta" style="flex:1">Budget cible : '+eur(sum(S.wish.map(function(w){return w.tgt})))+', Total actuel : '+eur(sum(S.wish.map(function(w){return w.cur})))+'</span><select id="ws">'+[["prio","Priorité"],["prix","Prix"],["date","Sortie"],["recent","Récents"]].map(function(o){return'<option value="'+o[0]+'"'+(ws===o[0]?" selected":"")+'>'+o[1]+'</option>'}).join("")+'</select><button class="btn" data-a="add" data-k="wish">+ Jeu</button></div>'+(l.length?l.map(wishRow).join(""):'<p class="empty">Ta wishlist est vide.</p>');
}
function vGear(){
var o=ownedGear(),w=S.gear.filter(function(g){return g.st==="Souhaité"});
return'<div class="bar"><span class="meta" style="flex:1">Valeur possédée : '+eur(sum(o.map(function(g){return g.price})))+'</span><button class="btn" data-a="add" data-k="gear">+ Matériel</button></div><h2>Possédé</h2>'+(o.length?o.map(gearRow).join(""):'<p class="empty">Aucun matériel.</p>')+'<h2>Souhaité : '+eur(sum(w.map(function(g){return g.price})))+'</h2>'+(w.length?w.map(gearRow).join(""):'<p class="empty">Rien dans ta liste.</p>')+'<h2>Abonnements : '+eur(sum(S.subs.map(function(x){return x.price})))+' / mois</h2>'+subRows()+'<div class="bar" style="margin-top:8px"><button class="btn" data-a="add" data-k="sub">+ Abonnement</button></div>'+cardSection();
}
function vNext(){
var st=steps();
return nextCard()+migBlock()+(st.length>1?'<h2>Ensuite</h2>'+st.slice(1).map(function(c){return'<div class="row" style="cursor:default"><div class="tile sq">'+esc(c.k.slice(0,3).toUpperCase())+'</div><div class="mid"><b>'+c.k+'</b><span class="meta" style="white-space:normal">'+esc(c.tip)+'</span></div></div>'}).join(""):"");
}
function br(l,p,v){return'<div class="barrow"><span>'+esc(l)+'</span><i><u style="width:'+Math.round(p)+'%"></u></i><b>'+v+'</b></div>'}
function vStats(){
var n=S.games.length||1,h='<h2>Statuts</h2>'+ST_G.map(function(s){var c=S.games.filter(function(g){return g.st===s}).length;return br(s,c/n*100,c)}).join("");
var hs=S.consoles.map(function(c){return sum(S.games.filter(function(g){return g.con===c.id}).map(function(g){return g.h}))}),mh=Math.max.apply(null,[1].concat(hs));
h+='<h2>Heures par console</h2>'+(S.consoles.length?S.consoles.map(function(c,i){return br(cl(c),hs[i]/mh*100,hs[i]+" h")}).join(""):'<p class="empty">Aucune console.</p>');
var rated=S.games.filter(function(g){return Number(g.stars)>0}),cs=sum(S.consoles.filter(function(c){return c.st!=="Prévue"}).map(function(c){return c.price})),gs=sum(S.games.map(function(g){return g.price})),ge=sum(ownedGear().map(function(g){return g.price}));
h+='<h2>Dépenses</h2>'+br("Consoles",cs/Math.max(1,cs+gs+ge)*100,eur(cs))+br("Jeux",gs/Math.max(1,cs+gs+ge)*100,eur(gs))+br("Matériel",ge/Math.max(1,cs+gs+ge)*100,eur(ge))+'<div class="barrow"><span><b>Total</b></span><span></span><b>'+eur(cs+gs+ge)+'</b></div>';
var sg={};S.games.forEach(function(g){if(g.saga)sg[g.saga]=(sg[g.saga]||0)+1});var sk=Object.keys(sg).sort(function(a,b){return sg[b]-sg[a]});
if(sk.length)h+='<h2>Par saga</h2>'+sk.map(function(k){return br(k,sg[k]/sk.reduce(function(m,x){return Math.max(m,sg[x])},1)*100,sg[k])}).join("");
var nf=S.games.filter(function(g){return g.st==="Terminé"}).length;
h+='<h2>Badges</h2><div class="chips">'+[1,5,10,25,50,100].map(function(n){return'<span class="chip '+(nf>=n?"ok":"")+'" style="'+(nf>=n?"":"opacity:.5")+'">'+n+' terminés</span>'}).join("")+'</div>';
if(S.trash.length)h+='<h2>Corbeille</h2>'+S.trash.map(function(x,i){return'<div class="row" style="cursor:default"><div class="mid"><b>'+esc(x.it.t||x.it.name||x.it.model||"?")+'</b><span class="meta">'+esc(x.k)+'</span></div><div class="end"><button class="mini" data-a="untrash" data-i="'+i+'">Restaurer</button></div></div>'}).join("");
var th=S.games.filter(function(g){return Number(g.h)>0}).sort(function(a,b){return b.h-a.h}).slice(0,5),tot=sum(S.games.map(function(g){return g.h}));
if(th.length)h+='<h2>Les plus joués</h2>'+th.map(function(g){return br(g.t,g.h/th[0].h*100,g.h+" h")}).join("");
var pv=S.games.filter(function(g){return Number(g.price)>0&&Number(g.h)>=1}).sort(function(a,b){return a.price/a.h-b.price/b.h}).slice(0,5);
if(pv.length)h+='<h2>Meilleur rapport qualité-prix</h2>'+pv.map(function(g,i){return br(g.t,100-i*15,(g.price/g.h).toFixed(1)+" €/h")}).join("");
if(tot||S.subs.length)h+='<p class="meta" style="margin-top:12px">'+(tot?"Soit environ "+(tot/24).toFixed(1)+" jours entiers de jeu. ":"")+(S.subs.length?"Abonnements : "+eur(sum(S.subs.map(function(x){return x.price}))*12)+" par an.":"")+'</p>';
h+='<div id="wk"></div>';
var rv=S.games.filter(function(g){return g.fmt==="Physique"&&(g.st==="Terminé"||g.st==="Abandonné")&&!Number(g.sold)});
h+='<h2>À revendre</h2>'+(rv.length?rv.map(function(g){var q=encodeURIComponent(g.t);return'<div class="row" style="cursor:default">'+gtile(g)+'<div class="mid"><b>'+esc(g.t)+'</b><span class="meta">'+esc(g.st)+(has(g.price)?", payé "+eur(g.price):"")+'</span></div><div class="end"><a class="meta" href="https://www.vinted.fr/catalog?search_text='+q+'" target="_blank" rel="noopener">Vinted</a><a class="meta" href="https://www.leboncoin.fr/recherche?text='+q+'" target="_blank" rel="noopener">Leboncoin</a></div></div>'}).join(""):'<p class="empty">Aucun jeu physique terminé à revendre.</p>');
var paid=sum(S.games.map(function(g){return g.price})),sold=sum(S.games.map(function(g){return g.sold}));
if(sold)h+='<p class="meta">Jeux : '+eur(paid)+' dépensés, '+eur(sold)+' revendus, coût réel '+eur(paid-sold)+'.</p>';
var gc={},fc={};S.games.forEach(function(g){var k=g.genre||"Non classé",f=g.fmt||"?";gc[k]=(gc[k]||0)+1;fc[f]=(fc[f]||0)+1});
if(S.games.length)h+='<h2>Par genre</h2>'+Object.keys(gc).sort(function(a,b){return gc[b]-gc[a]}).map(function(k){return br(k,gc[k]/S.games.length*100,gc[k])}).join("")+'<h2>Par format</h2>'+Object.keys(fc).map(function(k){return br(k,fc[k]/S.games.length*100,fc[k])}).join("");
var tp=S.games.filter(function(g){return g.xb&&g.xb.at}).sort(function(a,b){return b.xb.pct-a.xb.pct}).slice(0,6);
if(tp.length)h+='<h2>Succès : jeux les plus complétés</h2>'+tp.map(function(g){return br(g.t,g.xb.pct,g.xb.pct+"%")}).join("");
var mo={},ad=function(ts,p){if(!has(p)||!Number(p))return;var k=new Date(ts||Date.now()).toISOString().slice(0,7);mo[k]=(mo[k]||0)+Number(p)};
S.consoles.filter(function(c){return c.st!=="Prévue"}).forEach(function(c){ad(c.date||c.ts,c.price)});S.games.forEach(function(g){ad(g.ts,g.price)});ownedGear().forEach(function(g){ad(g.ts,g.price)});
var ks=Object.keys(mo).sort().reverse().slice(0,12),mm=Math.max.apply(null,[1].concat(ks.map(function(k){return mo[k]})));
h+='<h2>Dépenses par mois</h2>'+(ks.length?ks.map(function(k){return br(k,mo[k]/mm*100,eur(mo[k]))}).join("")+'<p class="meta">Mois = date d’achat des consoles, sinon date d’ajout dans l’appli.</p>':'<p class="empty">Aucune dépense saisie.</p>');
h+='<h2>Note moyenne</h2><p style="margin:6px 0">'+(rated.length?(sum(rated.map(function(g){return g.stars}))/rated.length).toFixed(1)+" / 5 sur "+rated.length+" jeu(x)":"Aucun jeu noté.")+'</p>';
return h;
}
function vPerf(){
var l=S.perf.slice().sort(function(a,b){return(b.ts||0)-(a.ts||0)}),by={};
S.perf.forEach(function(p){(by[p.t]=by[p.t]||[]).push(Number(p.fps)||0)});
var ks=Object.keys(by),h='<div class="bar"><span class="meta" style="flex:1">La Xbox n’a pas de compteur FPS intégré : note ce que le jeu affiche.</span><button class="btn" data-a="add" data-k="perf">+ Relevé</button></div>';
if(ks.length)h+='<h2>FPS moyen par jeu</h2>'+ks.map(function(k){var a=by[k].reduce(function(t,x){return t+x},0)/by[k].length;return br(k,Math.min(100,a/120*100),Math.round(a)+" fps")}).join("");
h+='<h2>Relevés</h2>'+(l.length?l.map(function(p){return'<div class="row" data-a="edit" data-k="perf" data-id="'+p.id+'">'+tile(p.t)+'<div class="mid"><b>'+esc(p.t)+'</b><span class="meta">'+[cname(p.con),p.res,p.mode,p.note].filter(Boolean).map(esc).join(", ")+'</span></div><div class="end"><span class="chip s1">'+(has(p.fps)?p.fps+" fps":"—")+'</span></div></div>'}).join(""):'<p class="empty">Aucun relevé.</p>');
return h;
}
S.xs="jeux";S.ign=[];S.links=[];S.lastRef=0;S.budget=0;S.subs=[];S.agenda=[];S.chal=null;S.hist=[];S.wlim=0;S.mbps=0;S.gsgoal=0;S.cards=[];S.ps=[];S.trash=[];S.mig={};
var CAPS=[],RAW={},PROBES=["account","achievements","dvr/screenshots","dvr/gameclips","presence"],NETT=null,RID=0,PT=null;
async function api(p,fresh){try{const r=await fetch("/api/xbl/"+p+(fresh?"?fresh=1":""));let j=null;try{j=await r.json()}catch(e){}return{ok:r.ok,status:r.status,data:j}}catch(e){return{ok:false,status:0,data:null}}}
function find(o,t,out=[]){if(Array.isArray(o))o.forEach(x=>find(x,t,out));else if(o&&typeof o==="object"){if(t(o))out.push(o);else Object.values(o).forEach(x=>find(x,t,out))}return out}
function err(r){const m=r.data&&r.data.error;return `<p class="empty">${m?esc(m):"Lecture impossible (code "+(r.status||"réseau")+"). Ouvre l’onglet Diagnostic."}</p>`}
async function xProfil(f){const r=await api("account",f);if(!r.ok)return err(r);
const u=((r.data||{}).profileUsers||[])[0]||{},s={};(u.settings||[]).forEach(x=>s[x.id]=x.value);
const pic=s.GameDisplayPicRaw||s.DisplayPic;
const st=[[s.Gamerscore,"gamerscore"],[s.AccountTier,"abonnement"],[s.Location,"lieu"]];
return `<div class="who">${pic?`<img src="${esc(pic)}" alt="">`:""}<div><h3>${esc(s.Gamertag||"—")}</h3><span class="meta">${esc(s.RealName||"")}</span></div></div><div class="grid">${st.map(x=>`<div class="stat"><b>${esc(x[0]||"—")}</b><span>${x[1]}</span></div>`).join("")}</div>${s.Bio?`<p>${esc(s.Bio)}</p>`:""}`}
async function xJeux(f){const r=await api("achievements",f);if(!r.ok)return err(r);
const l=find(r.data,o=>o.titleId&&(o.name||o.titleName));
if(!l.length)return '<p class="empty">Aucun jeu reconnu dans la réponse. Ouvre l’onglet Diagnostic.</p>';
return `<h2>${l.length} jeux</h2>`+l.map(g=>{const a=g.achievement||{},p=Math.round(a.progressPercentage||0),n=g.name||g.titleName;
return `<div class="row">${g.displayImage?`<img class="tile" src="${esc(g.displayImage)}" alt="">`:`<div class="tile">${esc(n.slice(0,2).toUpperCase())}</div>`}<div class="mid"><b>${esc(n)}</b><span class="meta">${a.currentAchievements!=null?a.currentAchievements+" / "+a.totalAchievements+" succès":""}${a.currentGamerscore!=null?", "+a.currentGamerscore+" / "+a.totalGamerscore+" G":""}</span></div><div class="end"><div class="pb"><u style="width:${p}%"></u></div><span class="meta">${p}%</span></div></div>`}).join("")}
function norm(o,k){const th=o.thumbnails||[],t=th.find(x=>/large/i.test(x.thumbnailType||""))||th[0]||{},u=((k==="img"?o.screenshotUris:o.gameClipUris)||[])[0]||{};
return{k,title:o.titleName||"",date:o.dateTaken||o.dateRecorded||o.datePublished||"",thumb:t.uri||(k==="img"?u.uri:""),url:u.uri||""}}
async function xCaps(f){const [a,b]=await Promise.all([api("dvr/screenshots",f),api("dvr/gameclips",f)]);
if(!a.ok&&!b.ok)return err(a);CAPS=[];
if(a.ok)find(a.data,o=>o.screenshotId).forEach(o=>CAPS.push(norm(o,"img")));
if(b.ok)find(b.data,o=>o.gameClipId).forEach(o=>CAPS.push(norm(o,"vid")));
CAPS.sort((x,y)=>String(y.date).localeCompare(String(x.date)));
if(!CAPS.length)return '<p class="empty">Aucune capture trouvée (ou format inconnu : voir Diagnostic).</p>';
return `<h2>${CAPS.length} captures</h2><div class="gal">${CAPS.map((c,i)=>`<div class="cap" data-a="xcap" data-i="${i}">${c.thumb?`<img src="${esc(c.thumb)}" alt="" loading="lazy">`:""}<span>${c.k==="vid"?"▶ ":""}${esc(c.title)}</span></div>`).join("")}</div>`}
async function xDiag(f){let h='<p class="meta">Teste chaque accès. Clique sur une ligne pour voir la réponse brute.</p>';
for(const p of PROBES){const r=await api(p,f);RAW[p]=r.data;const k=r.data&&typeof r.data==="object"?Object.keys(r.data).slice(0,8).join(", "):"";
h+=`<div class="row" data-a="xraw" data-raw="${p}" style="cursor:pointer"><span class="chip ${r.ok?"ok":"ko"}">${r.status||"réseau"}</span><div class="mid"><b>/${p}</b><span class="meta">${esc(k)}</span></div></div>`}
return h+'<pre class="raw" id="raw" hidden></pre>'}

function vXbox(f){var subs=[["jeux","Succès"],["caps","Captures"],["diag","Diagnostic"]];
var hd='<div class="chips">'+subs.map(function(s){return'<button class="chipb'+(S.xs===s[0]?" on":"")+'" data-a="xs" data-v="'+s[0]+'">'+s[1]+'</button>'}).join("")+'</div>';
return({profil:xProfil,jeux:xJeux,caps:xCaps,diag:xDiag})[S.xs](f).then(function(x){return hd+x+'<div style="margin-top:20px"><button class="ghost" data-a="xr">Actualiser</button></div>'})}
function vNet(){return'<h2>Réseau et console</h2><p class="meta">GamingHub peut détecter automatiquement ta Xbox lorsqu’elle est allumée et mémoriser les informations nécessaires pour les prochains démarrages.</p><section class="ncard"><div class="top"><b>Ma Xbox</b><span class="chip" id="xboxDetectState">Non configurée</span></div><div class="bar"><input id="nip" inputmode="decimal" autocomplete="off" placeholder="IP locale (facultative), ex. 192.168.1.20"><button class="ghost" data-a="nets" type="button">Enregistrer l’IP</button></div><div class="bar"><button class="btn" data-a="xdetect" type="button">Détecter ma Xbox</button><span class="meta" id="xdmsg" role="status" aria-live="polite"></span></div><p class="meta">Première configuration : allume la Xbox et garde-la sur le même réseau Wi-Fi que l’appareil qui exécute GamingHub. L’application récupère alors automatiquement son identifiant SmartGlass.</p></section><section class="ncard"><b>Allumer la console</b><p class="meta">Une fois la détection effectuée, utilise ce bouton pour envoyer la commande de démarrage réseau.</p><div class="bar"><button class="btn" data-a="pwr" type="button">Allumer ma Xbox</button><span class="meta" id="pwm" role="status" aria-live="polite"></span></div><p class="meta">Important : cela fonctionne uniquement depuis un appareil connecté au réseau local de la Xbox. Un site hébergé uniquement sur Vercel ne peut pas envoyer directement ce paquet UDP.</p></section><div class="bar"><button class="ghost" data-a="mbps" type="button">Renseigner mon débit (Mbit/s)</button></div><div id="netc"></div><div id="evt"></div>'}
function startNet(){var tick=function(){fetch("/api/net/events").then(function(r){return r.json()}).then(function(l){var e=$("#evt");if(e)e.innerHTML=l.length?'<h2>Dernières coupures</h2>'+l.slice(-8).reverse().map(function(x){return'<div class="row" style="cursor:default"><div class="mid"><b>'+esc(x.k)+', '+esc(x.n)+'</b></div><div class="end"><span class="meta">'+esc(x.t)+'</span></div></div>'}).join(""):'<p class="meta">Aucune coupure enregistrée.</p>'}).catch(function(){});fetch("/api/net").then(function(r){return r.json()}).then(drawNet).catch(function(){})};
fetch("/api/net/config").then(function(r){return r.json()}).then(function(c){var i=$("#nip");if(i&&!i.value)i.value=c.console||"";var st=$("#xboxDetectState");if(st)st.textContent=c.liveid?"Détectée : "+(c.name||"Xbox"):"Non configurée"}).catch(function(){});
tick();NETT=setInterval(tick,2000)}
function drawNet(d){var el=$("#netc");if(!el)return;var ns=Object.keys(d.targets||{});
if(el.dataset.n!==ns.join("|")){el.dataset.n=ns.join("|");el.innerHTML=ns.map(function(n,i){return'<div class="ncard"><div class="top"><b>'+esc(n)+'</b><span class="meta" id="nh'+i+'"></span></div><div class="grid" id="ns'+i+'"></div><canvas id="nc'+i+'" height="90"></canvas></div>'}).join("")}
ns.forEach(function(n,i){var t=d.targets[n],f=function(v,u){return v==null?"—":v+u};$("#nh"+i).textContent=t.host;var cc=$("#nc"+i).parentNode;if(cc)cc.style.borderColor=(t.loss>5||t.avg>100)?"#c0392b":"";
$("#ns"+i).innerHTML=[[f(t.last," ms"),"ping"],[f(t.avg," ms"),"moyenne"],[f(t.jitter," ms"),"gigue"],[t.loss+" %","perte"]].map(function(x){return'<div class="stat"><b>'+x[0]+'</b><span>'+x[1]+'</span></div>'}).join("");
spark($("#nc"+i),t.samples||[])})}
function spark(c,s){var w=c.width=c.clientWidth,h=c.height,x=c.getContext("2d"),v=s.filter(function(a){return a!=null}),mx=Math.max(50,Math.max.apply(null,v.concat([0])))*1.1,dx=w/Math.max(1,s.length-1),pen=false;
x.clearRect(0,0,w,h);x.strokeStyle=getComputedStyle(document.documentElement).getPropertyValue("--ac");x.lineWidth=2;x.beginPath();
s.forEach(function(a,i){if(a==null){pen=false;return}var X=i*dx,Y=h-a/mx*h;if(pen)x.lineTo(X,Y);else{x.moveTo(X,Y);pen=true}});x.stroke();
x.fillStyle="#c0392b";s.forEach(function(a,i){if(a==null)x.fillRect(i*dx-1,0,3,h)})}
function draw(fresh){clearInterval(NETT);var id=++RID,app=$("#app"),r=({home:vHome,games:vGames,consoles:vConsoles,wish:vWish,gear:vGear,next:vNext,stats:vStats,perf:vPerf,xbox:vXbox,net:vNet})[S.tab](fresh);
if(r&&r.then){app.innerHTML='<p class="empty">Chargement…</p>';r.then(function(x){if(id===RID)app.innerHTML=x})}else{app.innerHTML=r;if(S.tab==="net")startNet();if(S.tab==="home"){loadEpic();loadNow();loadMem();NETT=setInterval(loadNow,6e4)}if(S.tab==="stats")loadWeeks()}}
function persist(){clearTimeout(PT);PT=setTimeout(function(){fetch("/api/data",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(dataObj())}).catch(function(){})},300)}
var JH={"Content-Type":"application/json"};
function gtile(g){return g.xb&&g.xb.img?'<img class="tile" src="'+esc(g.xb.img)+'" alt="">':tile(g.t)}
function syncXbox(){return api("achievements").then(function(r){
if(!r.ok)return-1;var l=find(r.data,function(o){return o.titleId&&(o.name||o.titleName)}),add=0;
l.forEach(function(g){var id=String(g.titleId),n=g.name||g.titleName,a=g.achievement||{};if(S.ign.indexOf(id)>=0)return;
var xb={id:id,pct:Math.round(a.progressPercentage||0),a:a.currentAchievements,at:a.totalAchievements,gs:a.currentGamerscore,gst:a.totalGamerscore,img:g.displayImage||""};
var ex=S.games.filter(function(x){return(x.xb&&x.xb.id===id)||String(x.t).toLowerCase()===n.toLowerCase()})[0];
if(ex)ex.xb=xb;else{S.games.push({id:uid(),ts:Date.now(),t:n,con:"",fmt:"Numérique",st:xb.pct>=100?"Terminé":"À jouer",stars:"0",h:"",price:"",xb:xb});add++}});
var tg=sum(S.games.map(function(g){return g.xb&&g.xb.gs})),td=lk(new Date()),lh=S.hist[S.hist.length-1];if(tg){if(lh&&lh.d===td)lh.p=tg;else S.hist.push({d:td,p:tg});S.hist=S.hist.slice(-90)}persist();return add}).catch(function(){return-1})}
function setTheme(theme){var value=theme==="dark"?"dark":"light";document.documentElement.dataset.theme=value;try{localStorage.setItem("theme",value)}catch(x){}document.querySelectorAll("[data-a='theme-set']").forEach(function(b){b.setAttribute("aria-pressed",b.dataset.v===value?"true":"false")})}
function boot(){try{var th0=localStorage.getItem("theme")||"light";setTheme(th0);var ac0=localStorage.getItem("accent");if(ac0)document.documentElement.dataset.accent=ac0}catch(x){setTheme("light")}fetch("/api/data").then(function(r){return r.json()}).then(function(d){apply(d||{})}).catch(function(){}).then(render).then(function(){syncXbox().then(function(n){if(n>0)render()});autoPrices()})}
function render(){
$("#nav").innerHTML=TABS.map(function(t){return'<button data-a="tab" data-v="'+t[0]+'" class="'+(S.tab===t[0]?"on":"")+'">'+t[1]+'</button>'}).join("");
draw();
}
document.addEventListener("click",function(e){
var el=e.target.closest("[data-a]");if(!el)return;var a=el.dataset.a,d=el.dataset;
if(a==="theme-set"){setTheme(d.v);return}
if(a==="theme"){setTheme(document.documentElement.dataset.theme==="dark"?"light":"dark");return}
if(a==="bud"){var bv=prompt("Budget mensuel jeux + matériel (€), 0 pour désactiver :",S.budget||"");if(bv!==null){S.budget=Math.max(0,Number(String(bv).replace(",","."))||0);persist();draw()}return}
if(a==="xdetect"){var msg=$("#xdmsg"),btn=el;if(msg)msg.textContent="Recherche sur le réseau local…";btn.disabled=true;fetch("/api/console/discover",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({console:$("#nip")?$("#nip").value.trim():""})}).then(function(r){return r.json().then(function(x){return{ok:r.ok,data:x}})}).then(function(x){if(msg)msg.textContent=x.ok?(x.data.warning||("Xbox détectée : "+x.data.name+", "+x.data.console)):(x.data.error||"Détection impossible.");var st=$("#xboxDetectState");if(st&&x.ok)st.textContent="Détectée : "+x.data.name}).catch(function(){if(msg)msg.textContent="Erreur réseau pendant la détection."}).finally(function(){btn.disabled=false});return}
if(a==="pwr"){var status=$("#pwm");if(status)status.textContent="Envoi de la commande…";fetch("/api/console/on",{method:"POST"}).then(function(r){return r.json().then(function(x){return{ok:r.ok,data:x}})}).then(function(x){if(status)status.textContent=x.ok?"Commande envoyée. Attends quelques secondes.":(x.data.error||"Impossible d’allumer la console.")}).catch(function(){if(status)status.textContent="Erreur réseau : vérifie que GamingHub fonctionne sur le même réseau que la Xbox."});return}
if(a==="gv"){S.gv=!S.gv;draw();return}
if(a==="batch"){$("#dlg").innerHTML='<h3>Importer une liste</h3><p class="meta">Un titre par ligne.</p><textarea id="bt" rows="8"></textarea><div class="acts"><span style="flex:1"></span><button class="ghost" data-a="close">Annuler</button><button class="btn" data-a="batchok">Ajouter</button></div>';$("#dlg").showModal();return}
if(a==="batchok"){var have={};S.games.forEach(function(g){have[String(g.t).toLowerCase()]=1});$("#bt").value.split("\n").forEach(function(t){t=t.trim();if(t&&!have[t.toLowerCase()]){have[t.toLowerCase()]=1;S.games.push({id:uid(),ts:Date.now(),t:t,con:"",fmt:"Numérique",st:"À jouer",stars:"0",h:"",price:""})}});persist();$("#dlg").close();render();return}
if(a==="wl"){var wv=prompt("Limite d’heures par semaine (0 pour désactiver) :",S.wlim||"");if(wv!==null){S.wlim=Math.max(0,Number(String(wv).replace(",","."))||0);persist();draw()}return}
if(a==="gsg"){var gv=prompt("Objectif de gamerscore (0 pour désactiver) :",S.gsgoal||"");if(gv!==null){S.gsgoal=Math.max(0,Number(gv)||0);persist();draw()}return}
if(a==="mbps"){var mv=prompt("Débit de ta connexion en Mbit/s (0 pour désactiver) :",S.mbps||"");if(mv!==null){S.mbps=Math.max(0,Number(String(mv).replace(",","."))||0);persist();draw()}return}
if(a==="mig"){S.mig[d.i]=!S.mig[d.i];persist();draw();return}
if(a==="untrash"){var tr=S.trash.splice(+d.i,1)[0];if(tr){S[LIST[tr.k]].unshift(tr.it);if(tr.it.xb)S.ign=S.ign.filter(function(i){return i!==tr.it.xb.id});persist();draw()}return}
if(a==="qrm"||a==="qup"||a==="qdn"){var ql=S.games.filter(function(g){return g.q==="1"}).sort(function(a,b){return(a.qn||0)-(b.qn||0)}),qi=ql.map(function(g){return g.id}).indexOf(d.id);if(a==="qrm"){ql[qi].q="";delete ql[qi].qn}else{var qj=qi+(a==="qup"?-1:1);if(qj>=0&&qj<ql.length){var t1=ql[qi].qn,t2=ql[qj].qn;ql[qi].qn=t2;ql[qj].qn=t1}}persist();draw();return}
if(a==="agdone"){var ag=S.agenda.filter(function(x){return x.id===d.id})[0];if(ag){var dg=new Date(ag.date+"T12:00:00");dg.setMonth(dg.getMonth()+Number(ag.rep));ag.date=lk(dg);persist();draw()}return}
if(a==="chal"){var cn=prompt("Combien de jeux veux-tu finir ? (0 pour supprimer)",S.chal?S.chal.n:3);if(cn===null)return;cn=Number(cn)||0;if(!cn){S.chal=null}else{var cd=prompt("Avant quelle date ? (AAAA-MM-JJ)",S.chal?S.chal.date:"");if(!cd||isNaN(new Date(cd)))return;S.chal={n:cn,date:cd,start:Date.now()}}persist();draw();return}
if(a==="accent"){var rt2=document.documentElement,L2=["","blue","red","purple"],nx2=L2[(L2.indexOf(rt2.dataset.accent||"")+1)%4];if(nx2)rt2.dataset.accent=nx2;else delete rt2.dataset.accent;try{localStorage.setItem("accent",nx2)}catch(x){}return}
if(a==="pick"){var fm=$("#pm").value,fg=$("#pg").value,fd=$("#pd").value,ok=function(g){return(!fm||g.mode===fm)&&(!fg||g.genre===fg)&&(!fd||g.dur===fd)},pl=S.games.filter(function(g){return ok(g)&&(g.st==="En cours"||(g.xb&&g.xb.pct>=50&&g.xb.pct<100))}),pl2=S.games.filter(function(g){return ok(g)&&g.st==="À jouer"}),pp=pl.length?pl:pl2,pg=pp[Math.floor(Math.random()*pp.length)];$("#pickr").textContent=pg?"Ce soir : "+pg.t+(pg.xb?" ("+pg.xb.pct+"% des succès)":""):"Aucun jeu ne correspond à ces filtres.";return}
if(a==="mem"){showMem();return}
if(a==="sync"){el.textContent="Sync…";syncXbox().then(function(n){if(n>0)render();else el.textContent=n<0?"Échec (voir Xbox > Diagnostic)":"Déjà à jour ✓"});return}
if(a==="wlink"){var wu=$("#wl").value.trim(),wm=$("#wmsg");if(!wu)return;el.textContent="…";
fetch("/api/link",{method:"POST",headers:JH,body:JSON.stringify({url:wu})}).then(function(r){return r.json()}).then(function(x){
if(x.error){el.textContent="Ajouter";wm.textContent=x.error;return}
S.wish.unshift({id:uid(),ts:Date.now(),t:x.title||wu,con:"",prio:"Moyenne",tgt:"",cur:x.price==null?"":x.price,url:x.url||wu,img:x.image||"",hist:x.price==null?[]:[{t:Date.now(),p:x.price}]});persist();render();
if(x.price==null)$("#wmsg").textContent="Ajouté, mais le prix n’a pas été trouvé : saisis-le à la main."}).catch(function(){el.textContent="Ajouter";wm.textContent="Erreur réseau."});return}
if(a==="wref"){var ws=S.wish.filter(function(w){return w.url}),i=0,ch=0,nx=function(){var w=ws[i++];if(!w){persist();render();var m=$("#wmsg");if(m)m.textContent=ch+" prix mis à jour sur "+ws.length;return}
el.textContent="Prix "+i+"/"+ws.length;
fetch("/api/link",{method:"POST",headers:JH,body:JSON.stringify({url:w.url})}).then(function(r){return r.json()}).then(function(x){if(x.price!=null){if(String(w.cur)!==String(x.price))ch++;w.cur=x.price;w.hist=(w.hist||[]).concat([{t:Date.now(),p:x.price}]).slice(-40);if(x.image&&!w.img)w.img=x.image}}).catch(function(){}).then(nx)};
if(!ws.length){el.textContent="Aucun lien";return}nx();return}
if(a==="xs"){S.xs=d.v;draw();return}
if(a==="xr"){draw(true);return}
if(a==="xcap"){var c=CAPS[+d.i];$("#dlg").classList.add("wide");$("#dlg").innerHTML=(c.k==="img"?'<img src="'+esc(c.url)+'" style="width:100%;display:block" alt="">':'<video controls playsinline style="width:100%" src="'+esc(c.url)+'" poster="'+esc(c.thumb)+'"></video>')+'<p class="meta">'+esc(c.title)+', '+esc(c.date)+'</p><div class="acts"><span style="flex:1"></span><button class="btn" data-a="close">Fermer</button></div>';$("#dlg").showModal();return}
if(a==="xraw"){var rw=$("#raw");rw.hidden=false;rw.textContent=JSON.stringify(RAW[d.raw],null,1).slice(0,4000);return}
if(a==="nets"){fetch("/api/net/config",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({console:$("#nip").value.trim()})}).then(function(r){el.textContent=r.ok?"Enregistré ✓":"Adresse invalide"});return}
if(a==="none")return;
if(a==="tab"){S.tab=d.v;render();return}
if(a==="add"){if(d.k==="perf"){api("presence",true).then(function(r){var l=find(r.data,function(o){return o.titleName&&(o.placement==="Full"||!o.placement)});openForm("perf");if(l.length&&$("#f_t"))$("#f_t").value=l[0].titleName})}else{openForm(d.k)}return}
if(a==="edit"){openForm(d.k,d.id);return}
if(a==="save"){saveForm();return}
if(a==="close"){$("#dlg").close();return}
if(a==="fs"){S.fs=d.v;render();return}
if(a==="data"){openData();return}
if(a==="bk"){var tx=JSON.stringify(dataObj()),lb=el.textContent;try{navigator.clipboard.writeText(tx).then(function(){el.textContent="Copié ✓";setTimeout(function(){el.textContent=lb},1800)},openData)}catch(x){openData()}return}
if(a==="rs"){try{navigator.clipboard.readText().then(function(t){try{apply(JSON.parse(t));persist();render();el.textContent="Restauré ✓"}catch(x){el.textContent="Rien à restaurer"}setTimeout(function(){el.textContent="Restaurer"},1800)},openData)}catch(x){openData()}return}
if(a==="del"){if(!d.sure){d.sure=1;el.textContent="Confirmer ?";return}var L=S[LIST[ED.kind]];if(ED.kind==="game"){var dg=L.filter(function(x){return x.id===ED.id})[0];if(dg&&dg.xb)S.ign.push(dg.xb.id)}var dx=L.filter(function(x){return x.id===ED.id})[0];if(dx){S.trash.unshift({k:ED.kind,it:dx,t:Date.now()});S.trash=S.trash.slice(0,20)}S[LIST[ED.kind]]=L.filter(function(x){return x.id!==ED.id});persist();$("#dlg").close();render();return}
if(a==="h"){S.games.forEach(function(g){if(g.id===d.id)g.h=(Number(g.h)||0)+1});persist();render();return}
if(a==="bought"){var w=S.wish.filter(function(x){return x.id===d.id})[0];if(w){S.games.unshift({id:uid(),ts:Date.now(),t:w.t,con:w.con||"",fmt:"Numérique",st:"À jouer",stars:"0",h:"",price:has(w.cur)?w.cur:w.tgt});S.wish=S.wish.filter(function(x){return x.id!==d.id});persist();render()}return}
if(a==="copy"){var t=$("#dt");t.select();try{navigator.clipboard.writeText(t.value)}catch(x){try{document.execCommand("copy")}catch(y){}}el.textContent="Copié";return}
if(a==="imp"){try{apply(JSON.parse($("#dt").value));persist();$("#dlg").close();render()}catch(x){el.textContent="Invalide"}return}
});
document.addEventListener("input",function(e){if(e.target.id==="q"){S.q=e.target.value;$("#list").innerHTML=gameList()}});
document.addEventListener("change",function(e){if(e.target.id==="ws"){S.wsort=e.target.value;render();return}if(e.target.id==="so"){S.sort=e.target.value;$("#list").innerHTML=gameList()}});
try{$("#today").textContent=new Date().toLocaleDateString("fr-FR",{weekday:"long",day:"numeric",month:"long"})}catch(e){}
document.addEventListener("input",function(e){if(e.target.id!=="gs")return;var q=e.target.value.toLowerCase().trim(),r=$("#gres");if(!q){r.innerHTML="";return}
var f=function(a,fn,k){return a.filter(function(x){return fn(x).toLowerCase().indexOf(q)>=0}).slice(0,6)};
r.innerHTML=f(S.games,function(g){return g.t+" "+(g.tags||"")+" "+(g.saga||"")}).map(gameRow).join("")+f(S.wish,function(w){return w.t}).map(wishRow).join("")+f(S.gear,function(g){return g.name+" "+g.cat}).map(gearRow).join("")||'<p class="empty">Aucun résultat.</p>'});
document.addEventListener("keydown",function(e){if(/INPUT|TEXTAREA|SELECT/.test(e.target.tagName||"")||e.ctrlKey||e.metaKey||$("#dlg").open)return;var m={"1":"home","2":"games","3":"consoles","4":"wish","5":"gear","6":"next","7":"perf","8":"stats","9":"xbox","0":"net"};
if(m[e.key]){S.tab=m[e.key];render()}else if(e.key==="n"){openForm("game")}else if(e.key==="/"){e.preventDefault();S.tab="home";render();var g=$("#gs");if(g)g.focus()}});
$("#dlg").addEventListener("close",function(){this.classList.remove("wide");this.innerHTML=""});
var authMode="login";
function authMessage(t){var e=document.getElementById("authMessage");if(e)e.textContent=t}
function authRequest(url,data){return fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)}).then(function(r){return r.json().then(function(j){if(!r.ok)throw new Error(j.error||"Erreur");return j})})}
function enterApp(user){document.body.classList.add("authed");document.getElementById("authGate").style.display="none";document.getElementById("mainApp").style.visibility="visible";document.getElementById("accountName").textContent=user||"Compte";fetch("/api/settings/xbl").then(function(r){return r.json()}).then(function(x){document.getElementById("xblKeyStatus").textContent=x.configured?"Clé OpenXBL enregistrée.":"Aucune clé OpenXBL enregistrée."});boot()}
document.getElementById("authSwitch").addEventListener("click",function(){authMode=authMode==="login"?"register":"login";document.getElementById("authSubmit").textContent=authMode==="login"?"Se connecter":"Créer mon compte";document.getElementById("authSwitch").textContent=authMode==="login"?"Créer un compte":"J’ai déjà un compte";document.getElementById("authPassword").autocomplete=authMode==="login"?"current-password":"new-password";authMessage(authMode==="login"?"Connecte-toi à ton compte GamingHub.":"Crée ton compte personnel GamingHub.")});
document.getElementById("authForm").addEventListener("submit",function(e){e.preventDefault();var b=document.getElementById("authSubmit");b.disabled=true;authRequest(authMode==="login"?"/api/auth/login":"/api/auth/register",{username:document.getElementById("authUsername").value.trim(),password:document.getElementById("authPassword").value}).then(function(x){enterApp(x.username)}).catch(function(x){authMessage(x.message)}).finally(function(){b.disabled=false})});
document.getElementById("logoutBtn").addEventListener("click",function(){authRequest("/api/auth/logout",{}).then(function(){location.reload()})});
document.getElementById("saveXblKey").addEventListener("click",function(){var b=this;b.disabled=true;fetch("/api/settings/xbl",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({key:document.getElementById("xblKeyInput").value.trim()})}).then(function(r){return r.json().then(function(x){if(!r.ok)throw new Error(x.error||"Erreur");document.getElementById("xblKeyInput").value="";document.getElementById("xblKeyStatus").textContent=x.configured?"Clé enregistrée de façon chiffrée.":"Clé supprimée."})}).catch(function(x){document.getElementById("xblKeyStatus").textContent=x.message}).finally(function(){b.disabled=false})});
fetch("/api/auth/me").then(function(r){return r.json()}).then(function(x){if(x.authenticated)enterApp(x.username)}).catch(function(){});
</script>
</body>
</html>
"""


if __name__ == "__main__":
    lan = "--lan" in sys.argv
    if lan:
        print("Sur ton téléphone (même Wi-Fi) : http://%s:5000" % lan_ip())
    threading.Thread(target=monitor, daemon=True).start()
    threading.Thread(target=tracker, daemon=True).start()
    app.run(host="0.0.0.0" if lan else "127.0.0.1", port=5000)
