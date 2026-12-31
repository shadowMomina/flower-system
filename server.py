# Flower Recommendation System backend. Uses only the Python standard library.
import hashlib, json, os, random, re, secrets, sqlite3
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "flowers.db")
SESSIONS = {}  # token -> user email

def query(sql, args=()):
    con = sqlite3.connect(DB)
    with con:
        rows = con.execute(sql, args).fetchall()
    con.close()
    return rows

def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)

def add_user(name, email, password):
    salt = os.urandom(16)
    query("INSERT INTO users VALUES (?,?,?,?)", (email, name, salt, hash_pw(password, salt)))

def setup():
    query("CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY, name TEXT, salt BLOB, hash BLOB)")
    query("CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, email TEXT, items TEXT, status TEXT)")
    if not query("SELECT 1 FROM users WHERE email=?", ("ali@gmail.com",)):
        add_user("Ali", "ali@gmail.com", "Ali@123")

class Handler(BaseHTTPRequestHandler):
    def send(self, code, body, kind="application/json", cookie=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie + "; Path=/; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(data)

    def token(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["sid"].value if "sid" in c else ""

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if self.path == "/api/me":
            rows = query("SELECT name FROM users WHERE email=?", (SESSIONS.get(self.token()),))
            return self.send(200, {"name": rows[0][0] if rows else None})
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        try:
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            email = str(d.get("email", "")).strip().lower()
            pw = str(d.get("password", ""))
            user = SESSIONS.get(self.token())
            if self.path == "/api/register":
                name = str(d.get("name", "")).strip()
                if not name or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    return self.send(400, {"error": "Enter your name and a valid email."})
                if len(pw) < 6:
                    return self.send(400, {"error": "Password must be at least 6 characters."})
                try:
                    add_user(name, email, pw)
                except sqlite3.IntegrityError:
                    return self.send(409, {"error": "This email is already registered."})
                return self.send(200, {"message": "Registration successful. Please log in."})
            if self.path == "/api/login":
                rows = query("SELECT name, salt, hash FROM users WHERE email=?", (email,))
                if not rows or not secrets.compare_digest(hash_pw(pw, rows[0][1]), rows[0][2]):
                    return self.send(401, {"error": "Invalid email or password."})
                t = secrets.token_hex(16)
                SESSIONS[t] = email
                return self.send(200, {"name": rows[0][0]}, cookie="sid=" + t)
            if self.path == "/api/logout":
                SESSIONS.pop(self.token(), None)
                return self.send(200, {})
            if not user:
                return self.send(401, {"error": "Please log in before placing an order."})
            if self.path == "/api/order":
                if not d.get("items"):
                    return self.send(400, {"error": "Your cart is empty. Add an item before placing an order."})
                oid = "QB-%06d" % random.randrange(1000000)
                query("INSERT INTO orders VALUES (?,?,?,?)", (oid, user, json.dumps(d["items"]), "placed"))
                return self.send(200, {"id": oid})
            if self.path == "/api/cancel":
                query("UPDATE orders SET status='cancelled' WHERE id=? AND email=?", (str(d.get("id")), user))
                return self.send(200, {"message": "Order has been cancelled successfully."})
            self.send(404, {"error": "Not found"})
        except (ValueError, AttributeError):
            self.send(400, {"error": "Bad request."})

setup()
print("Open http://localhost:8000  (press Ctrl+C to stop)")
ThreadingHTTPServer(("0.0.0.0" if "PORT" in os.environ else "127.0.0.1", int(os.environ.get("PORT", 8000))), Handler).serve_forever()
