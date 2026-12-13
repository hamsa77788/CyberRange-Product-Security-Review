import os, sqlite3
from functools import wraps
from flask import Flask, g, request, session, redirect, url_for, flash, jsonify, abort, send_file, render_template_string, current_app, send_from_directory
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
app.config["DATABASE"] = os.path.join(app.root_path, "instance", "cyberrange.sqlite")
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "instance", "uploads")
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {"txt", "pdf", "zip", "png", "jpg"}

LAYOUT = """
<!doctype html><html><head><title>CyberRange CTF</title>
<style>
body{background:#101722;color:#e8eef7;font:16px Arial;margin:35px auto;max-width:1000px;padding:0 20px}
a{color:#65d6c5;margin-right:12px} input,textarea,select{display:block;margin:8px 0 16px;padding:10px;width:95%;background:#172333;color:white;border:1px solid #52647b}
button{padding:10px 16px;background:#55cdbb;border:0;border-radius:5px;cursor:pointer}
.card{background:#1b293a;border:1px solid #30445c;padding:18px;border-radius:10px;margin:12px 0}
small,.muted{color:#a9b7c8}.flash{background:#493c22;padding:10px;margin:10px 0}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #34475e;text-align:left}
</style></head><body>
<nav><a href="/dashboard">CyberRange</a><a href="/profile">Profile</a><a href="/logout">Logout</a></nav>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
{{ body|safe }}
</body></html>
"""

def page(body, **kwargs):
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'player');
CREATE TABLE IF NOT EXISTS teams(id INTEGER PRIMARY KEY, name TEXT UNIQUE, captain_id INTEGER,
 invite_code TEXT);
CREATE TABLE IF NOT EXISTS members(team_id INTEGER, user_id INTEGER, member_role TEXT DEFAULT 'member',
 PRIMARY KEY(team_id,user_id));
CREATE TABLE IF NOT EXISTS competitions(id INTEGER PRIMARY KEY, name TEXT, description TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS challenges(id INTEGER PRIMARY KEY, competition_id INTEGER, title TEXT,
 category TEXT, description TEXT, points INTEGER, flag_hash TEXT, hint TEXT, file_name TEXT,
 is_published INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, user_id INTEGER, team_id INTEGER,
 challenge_id INTEGER, submitted_flag TEXT, is_correct INTEGER, submitted_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS solves(id INTEGER PRIMARY KEY, team_id INTEGER, challenge_id INTEGER,
 points_awarded INTEGER, solved_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS announcements(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn: conn.close()

def setup():
    conn = db()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        demo = [
            ("admin","admin@cyberrange.local","AdminPass!2026","admin"),
            ("maya","maya@cyberrange.local","MayaPass!2026","player"),
            ("omar","omar@cyberrange.local","OmarPass!2026","player"),
            ("sara","sara@cyberrange.local","SaraPass!2026","author")
        ]
        for u,e,p,r in demo:
            conn.execute("INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
                         (u,e,generate_password_hash(p),r))
        conn.execute("INSERT INTO teams VALUES(1,'NullPointers',2,'NULL-2026')")
        conn.execute("INSERT INTO teams VALUES(2,'PacketPirates',3,'PACKET-2026')")
        conn.execute("INSERT INTO members VALUES(1,2,'captain')")
        conn.execute("INSERT INTO members VALUES(2,3,'captain')")
        conn.execute("INSERT INTO competitions VALUES(1,'Winter CTF','Practice competition for web, crypto, forensics and reversing.','open')")
        for title,cat,desc,pts,flag,hint,pub in [
            ("Cookie Crumbs","Web","Inspect how identity and session state are handled.",100,"flag{cookie_crumbs}","What does the browser send on every request?",1),
            ("Hidden in Plain Sight","Forensics","Download the evidence bundle and inspect its metadata.",150,"flag{metadata_matters}","Look beyond the visible file contents.",1),
            ("Team Spirit","Web","A challenge about team membership and access boundaries.",200,"flag{teams_need_boundaries}","Compare the UI with what the server enforces.",0),
            ("The Scorekeeper","Business Logic","One successful solve should count once.",250,"flag{one_solve_one_score}","Think about simultaneous requests.",0)
        ]:
            conn.execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published)
                            VALUES(1,?,?,?,?,?,?,?)""",
                         (title,cat,desc,pts,generate_password_hash(flag),hint,pub))
        conn.execute("INSERT INTO announcements VALUES(1,1,'Welcome to Winter CTF','Welcome! Read the rules before submitting flags.')")
        conn.commit()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"): return redirect("/login")
            row = db().execute("SELECT role FROM users WHERE id=?", (session["user_id"],)).fetchone()
            if not row or row["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

def can_see_unpublished():
    uid = session.get("user_id")
    if not uid:
        return False
    row = db().execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()
    return bool(row) and row["role"] in ("admin", "author")

@app.before_request
def initialize():
    setup()

@app.route("/")
def index(): return redirect("/dashboard" if session.get("user_id") else "/login")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username=request.form.get("username","").strip()
        email=request.form.get("email","").strip()
        password=request.form.get("password","")
        if len(username)<3 or len(password)<8:
            flash("Username or password does not meet requirements."); return redirect("/register")
        try:
            cur=db().execute("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)",
                (username,email,generate_password_hash(password)))
            db().commit()
            session["user_id"]=cur.lastrowid
            return redirect("/dashboard")
        except Exception:
            flash("Registration failed."); return redirect("/register")
    return page("""<h1>Create player account</h1><form method=post>
      Username<input name=username><Email><input name=email><label>Password</label><input name=password type=password>
      <button>Create account</button></form>""")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        identity=request.form.get("identity","").strip()
        password=request.form.get("password","")
        # Search by username or email.
        sql = "SELECT * FROM users WHERE username = ? OR email = ?"
        user = db().execute(sql, (identity, identity)).fetchone()
        if user and check_password_hash(user["password_hash"],password):
            session["user_id"]=user["id"]; session["role"]=user["role"]
            return redirect("/dashboard")
        flash("Invalid credentials.")
    return page("""<h1>Sign in to CyberRange</h1><form method=post>
      <label>Username or email</label><input name=identity>
      <label>Password</label><input name=password type=password><button>Sign in</button></form>
      <p>Demo: admin / AdminPass!2026 · maya / MayaPass!2026 · omar / OmarPass!2026 · sara / SaraPass!2026</p>
      <a href=/register>Register</a>""")

@app.route("/logout")
def logout():
    session.pop("user_id",None)
    return redirect("/login")

@app.route("/dashboard")
@login_required
def dashboard():
    comps=db().execute("SELECT * FROM competitions ORDER BY id DESC").fetchall()
    anns=db().execute("SELECT announcements.*,users.username author FROM announcements JOIN users ON users.id=announcements.author_id ORDER BY id DESC").fetchall()
    body="<h1>CyberRange Operations Hub</h1><p>Welcome, "+str(session.get("user_id"))+"</p>"
    for c in comps: body+=f"<div class=card><h2>{c['name']}</h2><p>{c['description']}</p><a href=/competition/{c['id']}>Open competition</a> <a href=/leaderboard/{c['id']}>Leaderboard</a></div>"
    for a in anns: body+=f"<div class=card><h3>{a['title']}</h3><div>{a['body']}</div><small>By {a['author']}</small></div>"
    return page(body)

@app.route("/competition/<int:cid>")
@login_required
def competition(cid):
    comp = db().execute(
        "SELECT * FROM competitions WHERE id=?", (cid,)
    ).fetchone()

    if not comp:
        abort(404)

    sql = "SELECT * FROM challenges WHERE competition_id=?"
    if not can_see_unpublished():
        sql += " AND is_published=1"

    rows = db().execute(sql, (cid,)).fetchall()

    body = """
    <h1>{{ comp['name'] }}</h1>
    <p>{{ comp['description'] }}</p>

    {% for c in rows %}
        <div class="card">
            <h3>{{ c['title'] }}</h3>
            <p>{{ c['category'] }} · {{ c['points'] }} points</p>
            <p>{{ c['description'] }}</p>
            <a href="/challenge/{{ c['id'] }}">Open challenge</a>
        </div>
    {% endfor %}
    """

    return page(body, comp=comp, rows=rows)
@app.route("/challenge/<int:challenge_id>")
@login_required
def challenge(challenge_id):
    c=db().execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    if not c["is_published"] and not can_see_unpublished(): abort(404)
    return page("""<h1>{{c.title}}</h1><p>{{c.category}} · {{c.points}} points</p>
    <div class=card>{{c.description}}</div>
      {% if c.file_name %}<a href="/challenge-file/{{c.file_name}}">Download challenge file</a>{% endif %}
      <form method=post action="/submit/{{c.id}}"><label>Flag</label><input name=flag><button>Submit flag</button></form>""", c=c)

@app.route("/submit/<int:challenge_id>", methods=["POST"])
@login_required
def submit(challenge_id):
    conn=db(); c=conn.execute("SELECT * FROM challenges WHERE id=?",(challenge_id,)).fetchone()
    if not c: abort(404)
    if not c["is_published"] and not can_see_unpublished(): abort(404)
    team=conn.execute("SELECT t.* FROM teams t JOIN members m ON m.team_id=t.id WHERE m.user_id=? LIMIT 1",(session["user_id"],)).fetchone()
    if not team: flash("Join a team first."); return redirect(f"/challenge/{challenge_id}")
    flag=request.form.get("flag","").strip()
    correct=check_password_hash(c["flag_hash"],flag)
    conn.execute("INSERT INTO submissions(user_id,team_id,challenge_id,submitted_flag,is_correct) VALUES(?,?,?,?,?)",
                 (session["user_id"],team["id"],challenge_id,flag[:250],int(correct)))
    if correct:
        already=conn.execute("SELECT 1 FROM solves WHERE team_id=? AND challenge_id=?",
                             (team["id"],challenge_id)).fetchone()
        if already:
            flash("Your team already solved this challenge.")
        else:
            conn.execute("INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
                         (team["id"],challenge_id,c["points"]))
            flash("Correct flag! Points added.")
    else: flash("Incorrect flag.")
    conn.commit()
    return redirect(f"/challenge/{challenge_id}")

@app.route("/leaderboard/<int:cid>")
@login_required
def leaderboard(cid):
    rows=db().execute("""SELECT t.name,COALESCE(SUM(s.points_awarded),0) score FROM teams t
      LEFT JOIN solves s ON s.team_id=t.id GROUP BY t.id ORDER BY score DESC""").fetchall()
    return page("<h1>Leaderboard</h1><table><tr><th>Team</th><th>Score</th></tr>"+
                "".join(f"<tr><td>{r['name']}</td><td>{r['score']}</td></tr>" for r in rows)+"</table>")

@app.route("/team/<int:team_id>")
@login_required
def team_detail(team_id):
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t: abort(404)
    members=db().execute("SELECT users.username,members.member_role FROM members JOIN users ON users.id=members.user_id WHERE members.team_id=?",(team_id,)).fetchall()
    return page("<h1>Team: "+t["name"]+"</h1><ul>"+"".join(f"<li>{m['username']} — {m['member_role']}</li>" for m in members)+"</ul><a href=/api/team/"+str(team_id)+"/activity>Activity API</a>")

@app.route("/team/join",methods=["POST"])
@login_required
def join_team():
    team_id=request.form.get("team_id",type=int); code=request.form.get("invite_code","")
    t=db().execute("SELECT * FROM teams WHERE id=?",(team_id,)).fetchone()
    if not t or t["invite_code"]!=code: flash("Invalid invite."); return redirect("/dashboard")
    db().execute("INSERT OR IGNORE INTO members(team_id,user_id) VALUES(?,?)",(team_id,session["user_id"]))
    db().commit(); return redirect(f"/team/{team_id}")

@app.route("/profile",methods=["GET","POST"])
@login_required
def profile():
    if request.method=="POST":
        email=request.form.get("email","")
        db().execute("UPDATE users SET email=? WHERE id=?",(email,session["user_id"]))
        db().commit(); flash("Profile updated."); return redirect("/profile")
    u=db().execute("SELECT * FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return page("""<h1>Profile</h1><form method=post><label>Email</label><input name=email value="{{u.email}}">
      <label>Role preference</label><input name=role value="{{u.role}}"><button>Save</button></form>""",u=u)

@app.route("/challenge-file/<path:filename>")
@login_required
def challenge_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"],filename,as_attachment=True)
    
@app.route("/search")
@login_required
def search():
    q=request.args.get("q","")
    sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
    rows=db().execute(sql).fetchall()
    return page("<h1>Search</h1><form><input name=q value='"+q+"'><button>Search</button></form><ul>"+
                "".join(f"<li><a href=/challenge/{r['id']}>{r['title']}</a></li>" for r in rows)+"</ul>")

@app.route("/manage")
@role_required("admin","author")
def manage():
    rows=db().execute("SELECT * FROM challenges").fetchall()
    return page("<h1>Challenge Management</h1><a href=/manage/new>New challenge</a><ul>"+
                "".join(f"<li>{r['title']} · {r['points']} points</li>" for r in rows)+"</ul>")

@app.route("/manage/new",methods=["GET","POST"])
@role_required("admin","author")
def new_challenge():
    if request.method=="POST":
        f=request.files.get("file"); filename=None
        if f and f.filename:
            filename=secure_filename(f.filename)
            ext=filename.rsplit(".",1)[-1].lower() if "." in filename else ""
            if not filename or ext not in ALLOWED_EXTENSIONS:
                flash("File type not allowed."); return redirect("/manage/new")
            f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
        db().execute("""INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,file_name,is_published)
          VALUES(1,?,?,?,?,?,?,?,1)""",
          (request.form.get("title"),request.form.get("category"),request.form.get("description"),
           request.form.get("points",100,type=int),generate_password_hash(request.form.get("flag","")),
           request.form.get("hint"),filename))
        db().commit(); return redirect("/manage")
    return page("""<h1>New challenge</h1><form method=post enctype=multipart/form-data>
      <label>Title</label><input name=title><label>Category</label><input name=category>
      <label>Description</label><textarea name=description></textarea><label>Points</label><input name=points type=number>
      <label>Flag</label><input name=flag><label>Hint</label><textarea name=hint></textarea>
      <label>Challenge file</label><input name=file type=file><button>Create</button></form>""")

@app.route("/manage/announcement",methods=["POST"])
@role_required("admin","author")
def announcement():
    db().execute("INSERT INTO announcements(author_id,title,body) VALUES(?,?,?)",
                 (session["user_id"],request.form.get("title",""),request.form.get("body","")))
    db().commit(); return redirect("/dashboard")

@app.route("/api/me")
@login_required
def api_me():
    u=db().execute("SELECT id,username,email,role FROM users WHERE id=?",(session["user_id"],)).fetchone()
    return jsonify(dict(u))

@app.route("/api/challenge/<int:cid>")
@login_required
def api_challenge(cid):
    c=db().execute("SELECT id,competition_id,title,category,description,points,file_name FROM challenges WHERE id=?",(cid,)).fetchone()
    if not c: abort(404)
    return jsonify(dict(c))

@app.route("/api/team/<int:tid>/activity")
@login_required
def api_team_activity(tid):
    member=db().execute("SELECT 1 FROM members WHERE team_id=? AND user_id=?",(tid,session["user_id"])).fetchone()
    role=db().execute("SELECT role FROM users WHERE id=?",(session["user_id"],)).fetchone()["role"]
    if not member and role!="admin": abort(403)
    rows=db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag,
      submissions.is_correct,submissions.submitted_at FROM submissions JOIN users
      ON users.id=submissions.user_id WHERE submissions.team_id=? ORDER BY submissions.id DESC""",(tid,)).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__=="__main__":
    with app.app_context(): setup()
    app.run(host="127.0.0.1",port=5000,debug=True)
