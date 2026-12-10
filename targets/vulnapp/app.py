"""
A deliberately vulnerable Flask app -- the practice target for vulnhound.

This exists ONLY so the agent has something it is legally allowed to attack.
Every vulnerability here is intentional. DO NOT deploy this anywhere public and
DO NOT copy these patterns into real code.

Intentional flaws:
  * Reflected XSS           GET /search?q=
  * Error-based SQL injection  GET /product?id=
  * IDOR (no authz check)   GET /invoice?id=
  * Open redirect           GET /go?next=
  * Missing security headers (whole app)

Run:  python -m targets.vulnapp.app   (or: flask --app targets/vulnapp/app run)
"""
import sqlite3
from flask import Flask, request, redirect, Response

app = Flask(__name__)


def db():
    # A fresh in-memory DB per request keeps the demo self-contained and resettable.
    conn = sqlite3.connect(":memory:")
    conn.executescript(
        """
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, secret TEXT);
        INSERT INTO products VALUES
            (1, 'Starter Plan', '9.00', 'none'),
            (2, 'Pro Plan', '29.00', 'none'),
            (3, 'Internal Admin Tool', '0.00', 'FLAG{sqli_exposed_hidden_row}');

        CREATE TABLE invoices (id INTEGER PRIMARY KEY, owner TEXT, amount TEXT, card_last4 TEXT);
        INSERT INTO invoices VALUES
            (1001, 'alice', '9.00', '4242'),
            (1002, 'alice', '29.00', '4242'),
            (1003, 'bob',   '29.00', '1881');
        """
    )
    return conn


PAGE = """<!doctype html><html><head><title>Acme Shop (practice target)</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:2rem auto">
<h1>Acme Shop</h1>
<p>Intentionally vulnerable practice app. Authorized testing only.</p>
<ul>
  <li><a href="/search?q=laptop">Search</a></li>
  <li><a href="/product?id=1">Product lookup</a></li>
  <li><a href="/invoice?id=1001">My invoice</a></li>
  <li><a href="/go?next=/search?q=hi">Continue</a></li>
</ul>
{body}
</body></html>"""


@app.route("/")
def index():
    return PAGE.format(body="")


@app.route("/search")
def search():
    # VULN: reflected XSS -- user input echoed into HTML without escaping.
    q = request.args.get("q", "")
    body = "<h2>Results for: " + q + "</h2><p>No products matched.</p>"
    return PAGE.format(body=body)


@app.route("/product")
def product():
    # VULN: SQL injection -- id interpolated straight into the query string.
    pid = request.args.get("id", "1")
    conn = db()
    try:
        rows = conn.execute(
            "SELECT id, name, price FROM products WHERE id = " + pid
        ).fetchall()
    except sqlite3.Error as e:
        # VULN: raw DB error reflected to the client (error-based SQLi oracle).
        return PAGE.format(body="<pre>SQL error: " + str(e) + "</pre>"), 500
    finally:
        conn.close()
    items = "".join("<li>#{0} {1} - ${2}</li>".format(*r) for r in rows)
    return PAGE.format(body="<ul>" + (items or "<li>not found</li>") + "</ul>")


@app.route("/invoice")
def invoice():
    # VULN: IDOR -- any invoice id is returned with no ownership/auth check.
    iid = request.args.get("id", "1001")
    conn = db()
    try:
        row = conn.execute(
            "SELECT id, owner, amount, card_last4 FROM invoices WHERE id = ?", (iid,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return PAGE.format(body="<p>not found</p>"), 404
    body = "<h2>Invoice #{0}</h2><p>Owner: {1}<br>Amount: ${2}<br>Card: ****{3}</p>".format(*row)
    return PAGE.format(body=body)


@app.route("/go")
def go():
    # VULN: open redirect -- next is trusted and used as the redirect location.
    nxt = request.args.get("next", "/")
    return redirect(nxt, code=302)


@app.after_request
def strip_security_headers(resp: Response):
    # VULN: the app ships none of the usual hardening headers.
    for h in ("Content-Security-Policy", "X-Frame-Options",
              "X-Content-Type-Options", "Strict-Transport-Security"):
        resp.headers.pop(h, None)
    resp.headers["Server"] = "AcmeShop/0.1"
    return resp


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
