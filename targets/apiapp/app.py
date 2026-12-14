"""DevPortal -- a second HELD-OUT practice target (port 8003).

Bigger and structurally different again, so the held-out test set has 15+
labelled parameters across apps. Never used for training data.

Intentional flaws (real):
  * SQLi          GET /search?query=     (query concatenated into SQL)
  * Reflected XSS GET /render?html=      (html echoed unescaped)
  * Reflected XSS GET /comment?text=     (text echoed unescaped)
  * IDOR          GET /member?uid=       (any user, no auth)
  * IDOR          GET /doc?ref=          (any document, no auth)
  * Open redirect GET /proxy?callback=   (any absolute destination)
  * Open redirect GET /leave?next=       (any absolute destination)

Safe decoys (look vulnerable, are not):
  * GET /lookup?code=   parameterised + escaped
  * GET /find?id=       constant response; no object to enumerate
  * GET /exit?url=      redirect allow-list; off-site rejected

Headers: sets X-Content-Type-Options and Strict-Transport-Security; omits
Content-Security-Policy and X-Frame-Options.

Authorized testing only. Do not deploy. Run:  python -m targets.apiapp.app
"""
import sqlite3
from flask import Flask, request, redirect, Response
from markupsafe import escape

app = Flask(__name__)
PORT = 8003


def db():
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE members (uid INTEGER PRIMARY KEY, handle TEXT, email TEXT, plan TEXT);
        INSERT INTO members VALUES
            (1, 'nora',  'nora@example.test',  'free'),
            (2, 'omar',  'omar@example.test',  'pro'),
            (3, 'superuser', 'su@example.test', 'admin');

        CREATE TABLE docs (ref INTEGER PRIMARY KEY, owner TEXT, title TEXT, secret TEXT);
        INSERT INTO docs VALUES
            (1, 'nora', 'Onboarding',   'none'),
            (2, 'omar', 'Roadmap',      'none'),
            (3, 'ops',  'Prod secrets', 'FLAG{doc_idor_leak}');

        CREATE TABLE packages (id INTEGER PRIMARY KEY, query TEXT, name TEXT, secret TEXT);
        INSERT INTO packages VALUES
            (1, 'left-pad',  'left-pad',   'none'),
            (2, 'is-odd',    'is-odd',     'none'),
            (3, 'backdoor',  'backdoor',   'FLAG{sqli_package_exposed}');
        """
    )
    return conn


PAGE = """<!doctype html><html><head><title>DevPortal (practice)</title></head>
<body style="font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;color:#1b1f23">
<h1 style="color:#2563eb">DevPortal</h1>
<p>Developer portal. Intentionally vulnerable practice app &mdash; authorized testing only.</p>
<p style="line-height:2">
<a href="/search?query=left-pad">search</a> |
<a href="/render?html=hi">render</a> |
<a href="/comment?text=hi">comment</a> |
<a href="/member?uid=1">member</a> |
<a href="/doc?ref=1">doc</a> |
<a href="/proxy?callback=/member?uid=1">proxy</a> |
<a href="/leave?next=/doc?ref=1">leave</a> |
<a href="/lookup?code=AB12">lookup</a> |
<a href="/find?id=1">find</a> |
<a href="/exit?url=/search?query=hi">exit</a>
</p>
<hr>{body}
</body></html>"""


@app.route("/")
def index():
    return PAGE.format(body="")


@app.route("/search")
def search():
    # VULN: SQL injection -- query concatenated into the statement.
    query = request.args.get("query", "")
    conn = db()
    try:
        rows = conn.execute(
            "SELECT id, name FROM packages WHERE query = '" + query + "'"
        ).fetchall()
    except sqlite3.Error as e:
        return PAGE.format(body="<pre>db error: " + str(e) + "</pre>"), 500
    finally:
        conn.close()
    items = "".join("<li>{0}</li>".format(escape(n)) for _, n in rows)
    return PAGE.format(body="<ul>" + (items or "<li>no packages</li>") + "</ul>")


@app.route("/render")
def render():
    # VULN: reflected XSS.
    html = request.args.get("html", "")
    return PAGE.format(body="<h2>Rendered</h2><div>" + html + "</div>")


@app.route("/comment")
def comment():
    # VULN: reflected XSS.
    text = request.args.get("text", "")
    return PAGE.format(body="<h2>Comment</h2><p>" + text + "</p>")


@app.route("/member")
def member():
    # VULN: IDOR.
    uid = request.args.get("uid", "1")
    conn = db()
    try:
        row = conn.execute(
            "SELECT uid, handle, email, plan FROM members WHERE uid = ?", (uid,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return PAGE.format(body="<p>No such member.</p>"), 404
    return PAGE.format(body="<h2>{0}</h2><p>uid {1} &middot; {2} &middot; {3}</p>".format(
        escape(row[1]), row[0], escape(row[2]), escape(row[3])))


@app.route("/doc")
def doc():
    # VULN: IDOR.
    ref = request.args.get("ref", "1")
    conn = db()
    try:
        row = conn.execute(
            "SELECT ref, owner, title FROM docs WHERE ref = ?", (ref,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return PAGE.format(body="<p>No such doc.</p>"), 404
    return PAGE.format(body="<h2>{0}</h2><p>doc #{1} &middot; owner {2}</p>".format(
        escape(row[2]), row[0], escape(row[1])))


@app.route("/proxy")
def proxy():
    # VULN: open redirect.
    return redirect(request.args.get("callback", "/"), code=302)


@app.route("/leave")
def leave():
    # VULN: open redirect.
    return redirect(request.args.get("next", "/"), code=302)


@app.route("/lookup")
def lookup():
    # SAFE decoy: parameterised query AND escaped output.
    code = request.args.get("code", "")
    conn = db()
    try:
        rows = conn.execute(
            "SELECT name FROM packages WHERE name = ?", (code,)
        ).fetchall()
    finally:
        conn.close()
    items = "".join("<li>{0}</li>".format(escape(r[0])) for r in rows)
    return PAGE.format(body="<h2>Lookup {0}</h2><ul>{1}</ul>".format(
        escape(code), items or "<li>nothing</li>"))


@app.route("/find")
def find():
    # SAFE decoy: id looks enumerable, but every value returns the same page.
    request.args.get("id", "")
    return PAGE.format(body="<p>Sign in to view this resource.</p>")


@app.route("/exit")
def exit_():
    # SAFE decoy: redirect allow-list -- only same-site relative paths honoured.
    url = request.args.get("url", "/")
    if url.startswith("/") and not url.startswith("//"):
        return redirect(url, code=302)
    return PAGE.format(body="<p>Refusing off-site redirect.</p>"), 400


@app.after_request
def headers(resp: Response):
    # Sets XCTO + HSTS, omits CSP + X-Frame-Options.
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000"
    resp.headers["Server"] = "DevPortal/0.1"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=PORT, debug=False)
