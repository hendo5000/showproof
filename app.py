import base64, mimetypes, os, sqlite3, secrets, json, uuid, requests, time, threading
from datetime import datetime
from urllib.parse import urlparse
from flask import (Flask, g, request, session, redirect, render_template, send_from_directory,
                   abort, flash, url_for)

from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

mimetypes.add_type("font/woff2", ".woff2")

DATA = os.environ.get("DATA_DIR", "/data")
MEDIA = os.path.join(DATA, "media")
os.makedirs(MEDIA, exist_ok=True)
KEY = os.environ.get("SETLISTFM_API_KEY", "")
COBALT = os.environ.get("COBALT_URL", "").rstrip("/")
IMG = {"jpg", "jpeg", "png", "gif", "webp", "avif"}
VID = {"mp4", "mov", "webm", "m4v"}

def secret():
    if os.environ.get("SECRET_KEY"): return os.environ["SECRET_KEY"]
    p = os.path.join(DATA, "secret")
    if not os.path.exists(p): open(p, "w").write(secrets.token_hex(32))
    return open(p).read()

app = Flask(__name__)
app.secret_key = secret()
app.config.update(MAX_CONTENT_LENGTH=4 * 1024**3, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True, PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 365)

def conn():
    c = sqlite3.connect(os.path.join(DATA, "app.db")); c.row_factory = sqlite3.Row; return c
with conn() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE, pw TEXT, admin INT DEFAULT 0);
    CREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY, used_by INT);
    CREATE TABLE IF NOT EXISTS concerts(id INTEGER PRIMARY KEY, user_id INT, artist TEXT, venue TEXT, city TEXT,
      date TEXT, notes TEXT DEFAULT '', setlist TEXT DEFAULT '[]', sid TEXT, UNIQUE(user_id, sid));
    CREATE TABLE IF NOT EXISTS media(id INTEGER PRIMARY KEY, concert_id INT, file TEXT, kind TEXT);
    CREATE TABLE IF NOT EXISTS venues(id INTEGER PRIMARY KEY, name TEXT, city TEXT, file TEXT, tried REAL DEFAULT 0, UNIQUE(name, city));
    CREATE TABLE IF NOT EXISTS attendees(concert_id INT, user_id INT, PRIMARY KEY(concert_id, user_id));
    CREATE TABLE IF NOT EXISTS prefs(user_id INTEGER PRIMARY KEY, theme TEXT DEFAULT 'system', accent TEXT DEFAULT 'blue');
    """)
    for stmt in ("ALTER TABLE users ADD COLUMN sfm_user TEXT DEFAULT ''", "ALTER TABLE users ADD COLUMN last_sync REAL DEFAULT 0",
                 "ALTER TABLE concerts ADD COLUMN poster TEXT", "ALTER TABLE media ADD COLUMN uploader INT",
                 "ALTER TABLE media ADD COLUMN platform TEXT"):
        try: c.execute(stmt)
        except sqlite3.OperationalError: pass

def db():
    if "db" not in g: g.db = conn()
    return g.db
@app.teardown_appcontext
def _close(e):
    d = g.pop("db", None)
    if d: d.close()
def q(sql, *a): return db().execute(sql, a).fetchall()
def run(sql, *a):
    cur = db().execute(sql, a); db().commit(); return cur

def csrf():
    session.setdefault("t", secrets.token_hex(16)); return session["t"]
app.jinja_env.globals["tok"] = lambda: Markup(f'<input type=hidden name=t value="{csrf()}">')

THEMES = [("system", "System"), ("light", "Light"), ("dark", "Dark")]
ACCENTS = [("blue", "Royal blue", "#2b59e0"), ("sky", "Sky", "#0284c7"), ("teal", "Teal", "#0d9488"),
           ("emerald", "Emerald", "#059669"), ("amber", "Amber", "#d97706"), ("crimson", "Crimson", "#e11d48")]
THEME_KEYS = {t[0] for t in THEMES}
ACCENT_KEYS = {a[0] for a in ACCENTS}
DEFAULT_PREFS = {"theme": "system", "accent": "blue"}

@app.context_processor
def appearance(): return {"prefs": g.get("prefs") or DEFAULT_PREFS, "themes": THEMES, "accents": ACCENTS}

@app.before_request
def guard():
    if request.method == "POST" and not secrets.compare_digest(request.form.get("t", ""), session.get("t", "x")):
        abort(400)
    uid = session.get("uid")
    g.user = (q("SELECT * FROM users WHERE id=?", uid) or [None])[0] if uid else None
    g.prefs = dict(DEFAULT_PREFS)
    if g.user:
        row = q("SELECT theme, accent FROM prefs WHERE user_id=?", g.user["id"])
        if row:
            g.prefs["theme"] = row[0]["theme"] if row[0]["theme"] in THEME_KEYS else "system"
            g.prefs["accent"] = row[0]["accent"] if row[0]["accent"] in ACCENT_KEYS else "blue"
    if not g.user and request.endpoint not in ("login", "join", "static", "logo", "touch_icon"):
        return redirect(url_for("login"))

def sfm(path, **params):
    if not KEY: raise RuntimeError("SETLISTFM_API_KEY is not set")
    r = requests.get("https://api.setlist.fm/rest/1.0/" + path, params=params, timeout=20,
                     headers={"x-api-key": KEY, "Accept": "application/json"})
    r.raise_for_status(); return r.json()

def norm(s):
    d, m, y = s["eventDate"].split("-")
    songs = [so["name"] for st in s.get("sets", {}).get("set", []) for so in st.get("song", []) if so.get("name")]
    v = s.get("venue", {}); ci = v.get("city", {})
    city = ", ".join(x for x in [ci.get("name"), ci.get("country", {}).get("name")] if x)
    return dict(sid=s["id"], artist=s["artist"]["name"], venue=v.get("name", ""), city=city, date=f"{y}-{m}-{d}", setlist=songs)

def save(uid, s):
    run("INSERT OR IGNORE INTO concerts(user_id,artist,venue,city,date,setlist,sid) VALUES(?,?,?,?,?,?,?)",
        uid, s["artist"], s["venue"], s["city"], s["date"], json.dumps(s["setlist"]), s["sid"])

# ---------- auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = (q("SELECT * FROM users WHERE name=?", request.form["name"].strip()) or [None])[0]
        if u and check_password_hash(u["pw"], request.form["pw"]):
            session.clear(); session["uid"] = u["id"]; session.permanent = True; return redirect("/")
        flash("Wrong name or password")
    return render_template("login.html", first=not q("SELECT 1 FROM users"))

@app.route("/join", methods=["GET", "POST"])
def join():
    tok = request.values.get("token", "")
    first = not q("SELECT 1 FROM users")
    if not first and not q("SELECT 1 FROM invites WHERE token=? AND used_by IS NULL", tok):
        abort(404)
    if request.method == "POST":
        name, pw = request.form["name"].strip(), request.form["pw"]
        if not name or len(pw) < 8: flash("Name required; password needs 8+ characters")
        elif q("SELECT 1 FROM users WHERE name=?", name): flash("Name taken")
        else:
            uid = run("INSERT INTO users(name,pw,admin) VALUES(?,?,?)", name, generate_password_hash(pw), int(first)).lastrowid
            if not first: run("UPDATE invites SET used_by=? WHERE token=?", uid, tok)
            session.clear(); session["uid"] = uid; session.permanent = True; return redirect("/")
    return render_template("join.html", tok_value=tok, first=first)

@app.post("/logout")
def logout(): session.clear(); return redirect(url_for("login"))

@app.route("/invites", methods=["GET", "POST"])
def invites():
    if not g.user["admin"]: abort(403)
    if request.method == "POST": run("INSERT INTO invites(token) VALUES(?)", secrets.token_urlsafe(16)); return redirect("/invites")
    return render_template("invites.html", rows=q("SELECT i.*, u.name AS who FROM invites i LEFT JOIN users u ON u.id=i.used_by"))

# ---------- concerts ----------
SORTS = {"date": "date DESC", "oldest": "date ASC", "artist": "artist COLLATE NOCASE", "venue": "venue COLLATE NOCASE",
         "city": "city COLLATE NOCASE", "added": "c.id DESC"}

def page(u):
    sort = request.args.get("sort", "date"); sort = sort if sort in SORTS else "date"
    year = request.args.get("year", "")
    sql = ("SELECT c.*, (SELECT COUNT(*) FROM media m WHERE m.concert_id=c.id) AS n FROM concerts c "
           "WHERE (c.user_id=? OR c.id IN (SELECT concert_id FROM attendees WHERE user_id=?))")
    a = [u["id"], u["id"]]
    if year.isdigit(): sql += " AND substr(c.date,1,4)=?"; a.append(year)
    years = [r["y"] for r in q("SELECT DISTINCT substr(date,1,4) y FROM concerts ORDER BY y DESC")]
    return render_template("home.html", who=u, rows=q(sql + " ORDER BY " + SORTS[sort], *a), years=years, sort=sort, year=year,
                           mine=u["id"] == g.user["id"])

@app.route("/")
def home(): return page(g.user)

@app.route("/u/<name>")
def user(name): return page((q("SELECT * FROM users WHERE name=?", name) or [None])[0] or abort(404))

@app.route("/people")
def people():
    return render_template("people.html", rows=q("SELECT name,(SELECT COUNT(*) FROM concerts WHERE user_id=users.id) n FROM users ORDER BY name"))

@app.route("/search")
def search():
    res, a, y = [], request.args.get("artist", "").strip(), request.args.get("year", "").strip()
    if a:
        try:
            p = {"artistName": a}
            if y: p["year"] = y
            res = [norm(s) for s in sfm("search/setlists", **p).get("setlist", [])]
        except Exception as e:
            flash(f"setlist.fm: {e}")
    return render_template("search.html", res=res, a=a, y=y)

@app.post("/add")
def add():
    try: save(g.user["id"], norm(sfm("setlist/" + request.form["sid"])))
    except Exception as e: flash(f"setlist.fm: {e}")
    return redirect("/")

def sync_user(uid, name):
    page = 1
    while page <= 100:
        d = sfm(f"user/{name}/attended", p=page)
        for s in d.get("setlist", []): save(uid, norm(s))
        if page * d.get("itemsPerPage", 20) >= d.get("total", 0): break
        page += 1; time.sleep(0.6)

def sync_bg(uid=None):
    with app.app_context():
        if uid: us = q("SELECT * FROM users WHERE id=? AND sfm_user!=''", uid)
        else: us = q("SELECT * FROM users WHERE sfm_user!='' AND last_sync<?", time.time() - 86400)
        for u in us:
            run("UPDATE users SET last_sync=? WHERE id=?", time.time(), u["id"])
            try: sync_user(u["id"], u["sfm_user"])
            except Exception as e: app.logger.warning("sync %s failed: %s", u["name"], e)

def loop():
    while True:
        try: sync_bg()
        except Exception: pass
        time.sleep(3600)

@app.route("/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        run("UPDATE users SET sfm_user=?, last_sync=0 WHERE id=?", request.form["sfm_user"].strip(), g.user["id"])
        threading.Thread(target=sync_bg, args=(g.user["id"],), daemon=True).start()
        flash("Saved. Importing in the background; refresh in a minute."); return redirect("/settings")
    return render_template("settings.html", u=q("SELECT * FROM users WHERE id=?", g.user["id"])[0],
        venues=q("SELECT DISTINCT venue, city FROM concerts WHERE user_id=? AND venue!='' ORDER BY venue", g.user["id"]))

@app.post("/appearance")
def save_appearance():
    theme = request.form.get("theme", "system")
    accent = request.form.get("accent", "blue")
    if theme not in THEME_KEYS: theme = "system"
    if accent not in ACCENT_KEYS: accent = "blue"
    run("INSERT INTO prefs(user_id,theme,accent) VALUES(?,?,?) "
        "ON CONFLICT(user_id) DO UPDATE SET theme=excluded.theme, accent=excluded.accent",
        g.user["id"], theme, accent)
    flash("Appearance saved")
    return redirect(url_for("settings"))

@app.post("/sync")
def sync():
    run("UPDATE users SET last_sync=0 WHERE id=?", g.user["id"])
    threading.Thread(target=sync_bg, args=(g.user["id"],), daemon=True).start()
    flash("Sync started; refresh in a minute."); return redirect("/settings")

@app.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        f = request.form
        songs = [s.strip() for s in f.get("setlist", "").splitlines() if s.strip()]
        cid = run("INSERT INTO concerts(user_id,artist,venue,city,date,setlist,notes) VALUES(?,?,?,?,?,?,?)",
                  g.user["id"], f["artist"], f["venue"], f["city"], f["date"], json.dumps(songs), f.get("notes", "")).lastrowid
        return redirect(f"/c/{cid}")
    return render_template("new.html", today=datetime.now().strftime("%Y-%m-%d"))

def owned(cid):
    c = (q("SELECT * FROM concerts WHERE id=?", cid) or [None])[0] or abort(404)
    return c

@app.route("/c/<int:cid>")
def concert(cid):
    c = owned(cid)
    att = q("SELECT u.id,u.name FROM attendees a JOIN users u ON u.id=a.user_id WHERE a.concert_id=?", cid)
    ids = {a["id"] for a in att} | {c["user_id"]}
    return render_template("concert.html", c=c, songs=json.loads(c["setlist"]), media=q("SELECT m.*, u.name uname FROM media m LEFT JOIN users u ON u.id=COALESCE(m.uploader,?) WHERE m.concert_id=? ORDER BY m.id", c["user_id"], cid),
        can=g.user["id"] in ids, mine=c["user_id"] == g.user["id"], att=att,
        owner=q("SELECT name FROM users WHERE id=?", c["user_id"])[0]["name"],
        others=[u for u in q("SELECT id,name FROM users ORDER BY name") if u["id"] not in ids])

@app.post("/c/<int:cid>/notes")
def notes(cid):
    editor(cid)
    run("UPDATE concerts SET notes=? WHERE id=?", request.form["notes"], cid); return redirect(f"/c/{cid}")

@app.post("/c/<int:cid>/upload")
def upload(cid):
    editor(cid)
    for f in request.files.getlist("files"):
        ext = (f.filename or "").rsplit(".", 1)[-1].lower()
        kind = "image" if ext in IMG else "video" if ext in VID else None
        if not kind: flash(f"Skipped {f.filename}: unsupported type"); continue
        name = f"{uuid.uuid4().hex}.{ext}"; f.save(os.path.join(MEDIA, name))
        add_media(cid, name, kind)
    return redirect(f"/c/{cid}")

CT = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif", "image/avif": "avif",
      "video/mp4": "mp4", "video/quicktime": "mov", "video/webm": "webm"}

def cobalt_fetch(url):
    """Ask cobalt to resolve a post URL, download every item, return [(path, kind)]."""
    r = requests.post(COBALT + "/", json={"url": url}, timeout=60,
                      headers={"Accept": "application/json", "Content-Type": "application/json"}).json()
    st = r.get("status")
    if st == "error": raise RuntimeError(r.get("error", {}).get("code", "cobalt error"))
    if st in ("tunnel", "redirect"): urls = [r["url"]]
    elif st == "picker": urls = [p["url"] for p in r["picker"]]
    else: raise RuntimeError("unsupported cobalt response: " + str(st))
    out = []
    for u in urls:
        with requests.get(u, stream=True, timeout=120) as d:
            d.raise_for_status()
            ext = CT.get(d.headers.get("content-type", "").split(";")[0].strip())
            if not ext: continue
            name = f"{uuid.uuid4().hex}.{ext}"
            with open(os.path.join(MEDIA, name), "wb") as f:
                for chunk in d.iter_content(1 << 20): f.write(chunk)
            out.append((name, "image" if ext in IMG else "video"))
    if not out: raise RuntimeError("no downloadable media found")
    return out

@app.post("/c/<int:cid>/link")
def link(cid):
    editor(cid)
    url = request.form["url"].strip()
    if not COBALT: flash("COBALT_URL is not configured")
    elif not url.startswith(("http://", "https://")): flash("Paste a full link")
    else:
        try:
            for name, kind in cobalt_fetch(url):
                add_media(cid, name, kind, platform(url))
        except Exception as e: flash(f"cobalt: {e}")
    return redirect(f"/c/{cid}")

@app.get("/media/<int:mid>")
def media(mid):
    m = (q("SELECT * FROM media WHERE id=?", mid) or [None])[0] or abort(404)
    return send_from_directory(MEDIA, m["file"], conditional=True)

def rm_media(rows):
    for m in rows:
        try: os.remove(os.path.join(MEDIA, m["file"]))
        except OSError: pass
        run("UPDATE concerts SET poster=NULL WHERE poster=?", m["file"])
        run("DELETE FROM media WHERE id=?", m["id"])

@app.post("/media/<int:mid>/delete")
def del_media(mid):
    m = (q("SELECT m.*, c.user_id FROM media m JOIN concerts c ON c.id=m.concert_id WHERE m.id=?", mid) or [None])[0] or abort(404)
    editor(m["concert_id"])
    rm_media([m]); return redirect(f"/c/{m['concert_id']}")

@app.post("/c/<int:cid>/delete")
def del_concert(cid):
    if owned(cid)["user_id"] != g.user["id"]: abort(403)
    rm_media(q("SELECT * FROM media WHERE concert_id=?", cid)); run("DELETE FROM concerts WHERE id=?", cid); return redirect("/")

def editor(cid):
    c = owned(cid)
    if c["user_id"] != g.user["id"] and not q("SELECT 1 FROM attendees WHERE concert_id=? AND user_id=?", cid, g.user["id"]): abort(403)
    return c

@app.post("/c/<int:cid>/tag")
def tag(cid):
    if owned(cid)["user_id"] != g.user["id"]: abort(403)
    if request.form["uid"].isdigit() and q("SELECT 1 FROM users WHERE id=?", request.form["uid"]):
        run("INSERT OR IGNORE INTO attendees VALUES(?,?)", cid, int(request.form["uid"]))
    return redirect(f"/c/{cid}")

@app.post("/c/<int:cid>/untag")
def untag(cid):
    if owned(cid)["user_id"] != g.user["id"]: abort(403)
    run("DELETE FROM attendees WHERE concert_id=? AND user_id=?", cid, request.form["uid"]); return redirect(f"/c/{cid}")

@app.post("/c/<int:cid>/poster")
def poster(cid):
    editor(cid); mid, f = request.form.get("mid"), request.files.get("file")
    if mid:
        m = q("SELECT file FROM media WHERE id=? AND concert_id=? AND kind='image'", mid, cid)
        if m: run("UPDATE concerts SET poster=? WHERE id=?", m[0]["file"], cid)
    elif f and f.filename:
        ext = f.filename.rsplit(".", 1)[-1].lower()
        if ext in IMG:
            name = f"{uuid.uuid4().hex}.{ext}"; f.save(os.path.join(MEDIA, name))
            add_media(cid, name, "image")
            run("UPDATE concerts SET poster=? WHERE id=?", name, cid)
        else: flash("Cover must be an image")
    return redirect(f"/c/{cid}")

@app.get("/cover/<int:cid>")
def cover(cid):
    return send_from_directory(MEDIA, owned(cid)["poster"] or abort(404), conditional=True)

LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#4d7cff"/><stop offset="1" stop-color="#1d3fae"/></linearGradient></defs>
<rect width="64" height="64" rx="14" fill="url(#g)"/><g fill="#fff"><rect x="14" y="13" width="9" height="20" rx="4.5"/><rect x="24" y="10" width="9" height="23" rx="4.5"/>
<rect x="34" y="10" width="9" height="23" rx="4.5"/><rect x="44" y="13" width="7" height="20" rx="3.5"/><rect x="14" y="26" width="37" height="24" rx="9"/></g>
<rect x="12" y="35" width="24" height="9" rx="4.5" fill="#fff" stroke="#2f5be0" stroke-width="2.5"/><rect x="42" y="41" width="10" height="10" fill="#0a1228"/></svg>"""

@app.get("/logo.svg")
def logo(): return app.response_class(LOGO, mimetype="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

ICON_PNG = base64.b64decode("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")

@app.get("/apple-touch-icon.png")
@app.get("/apple-touch-icon-precomposed.png")
def touch_icon(): return app.response_class(ICON_PNG, mimetype="image/png", headers={"Cache-Control": "public, max-age=86400"})

HUES = (225, 210, 198, 186, 172, 156, 138, 112, 88, 34, 12, 348)
app.jinja_env.filters["hue"] = lambda s: HUES[sum(map(ord, s or "x")) % len(HUES)]
app.jinja_env.filters["ts"] = lambda t: datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M") if t else "never"

def prettydate(s):
    try:
        d = datetime.strptime(s, "%Y-%m-%d")
        return f"{d.day} {d.strftime('%b %Y')}"
    except (TypeError, ValueError):
        return s or ""

app.jinja_env.filters["prettydate"] = prettydate

def platform(url):
    h = (urlparse(url).hostname or "").lower()
    for k, p in (("instagram", "instagram"), ("tiktok", "tiktok"), ("youtu", "youtube"), ("twitter", "x"), ("x.com", "x")):
        if k in h: return p
    return "link"

def add_media(cid, name, kind, plat=None):
    run("INSERT INTO media(concert_id,file,kind,uploader,platform) VALUES(?,?,?,?,?)", cid, name, kind, g.user["id"], plat)

def venue_row(n, c):
    run("INSERT OR IGNORE INTO venues(name,city) VALUES(?,?)", n, c)
    return q("SELECT * FROM venues WHERE name=? AND city=?", n, c)[0]

def venue_fetch(n, c):
    r = requests.get("https://en.wikipedia.org/w/api.php", timeout=10, headers={"User-Agent": "ShowProof/1.0 (self-hosted)"},
        params={"action": "query", "generator": "search", "gsrsearch": f"{n} {c}", "gsrlimit": 1, "prop": "pageimages",
                "piprop": "thumbnail", "pithumbsize": 900, "format": "json"}).json()
    for p in r.get("query", {}).get("pages", {}).values():
        words = [w.lower() for w in n.split() if len(w) > 3] or [n.lower()]
        src = p.get("thumbnail", {}).get("source")
        if src and any(w in p.get("title", "").lower() for w in words):
            d = requests.get(src, timeout=20, headers={"User-Agent": "ShowProof/1.0 (self-hosted)"})
            ext = CT.get(d.headers.get("content-type", "").split(";")[0].strip())
            if d.ok and ext in IMG:
                name = f"venue-{uuid.uuid4().hex}.{ext}"; open(os.path.join(MEDIA, name), "wb").write(d.content); return name

@app.get("/venue.img")
def venue_img():
    n, c = request.args.get("n", "").strip(), request.args.get("c", "").strip()
    if not n: abort(404)
    v = venue_row(n, c)
    if not v["file"] and not v["tried"]:
        run("UPDATE venues SET tried=? WHERE id=?", time.time(), v["id"])
        try:
            f = venue_fetch(n, c)
            if f: run("UPDATE venues SET file=? WHERE id=?", f, v["id"])
        except Exception as e: app.logger.info("venue image %s: %s", n, e)
        v = venue_row(n, c)
    return send_from_directory(MEDIA, v["file"] or abort(404), conditional=True)

@app.post("/venue/replace")
def venue_replace():
    n, c, f = request.form["n"].strip(), request.form["c"].strip(), request.files.get("file")
    ext = (f.filename or "").rsplit(".", 1)[-1].lower() if f else ""
    if ext not in IMG: flash("Venue image must be a picture"); return redirect("/settings")
    v = venue_row(n, c); name = f"venue-{uuid.uuid4().hex}.{ext}"; f.save(os.path.join(MEDIA, name))
    if v["file"]:
        try: os.remove(os.path.join(MEDIA, v["file"]))
        except OSError: pass
    run("UPDATE venues SET file=?, tried=? WHERE id=?", name, time.time(), v["id"])
    flash("Venue image updated"); return redirect("/settings")

ICONS = {"instagram": '<rect x="3" y="3" width="18" height="18" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.5" cy="6.5" r=".8"/>',
         "youtube": '<rect x="2" y="5" width="20" height="14" rx="5"/><path d="M10 9l5 3-5 3z"/>',
         "tiktok": '<path d="M14 3v11.5a3.5 3.5 0 11-3.5-3.5M14 3c.3 2.5 2 4 4.5 4.2"/>', "x": '<path d="M4 4l16 16M20 4L4 20"/>',
         "link": '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>'}
app.jinja_env.globals["ICONS"] = ICONS


threading.Thread(target=loop, daemon=True).start()
