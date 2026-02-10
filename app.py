from flask import Flask, render_template, request, redirect, session
import sqlite3
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
import base64

app = Flask(__name__)
app.secret_key = "exam_secret_key"

# ---------- DATABASE ----------
def get_db():
    return sqlite3.connect("database.db")

# ---------- PASSWORD HASHING ----------
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

# ---------- AES ENCRYPTION ----------
key = get_random_bytes(16)

def encrypt(text):
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(text.encode())
    return base64.b64encode(cipher.nonce + ciphertext).decode()

def decrypt(enc_text):
    raw = base64.b64decode(enc_text)
    nonce = raw[:16]
    ciphertext = raw[16:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt(ciphertext).decode()

# ---------- ROUTES ----------
@app.route("/", methods=["GET","POST"])
def login():
    if request.method == "POST":
        user = request.form["username"]
        pwd = hash_password(request.form["password"])

        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE username=? AND password=?", (user,pwd))
        data = cur.fetchone()

        if data:
            session["user"] = user
            return redirect("/exam")
    return render_template("login.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        user = request.form["username"]
        pwd = hash_password(request.form["password"])

        db = get_db()
        cur = db.cursor()
        cur.execute("INSERT INTO users VALUES (?,?)", (user,pwd))
        db.commit()
        return redirect("/")
    return render_template("register.html")

@app.route("/exam", methods=["GET","POST"])
def exam():
    if "user" not in session:
        return redirect("/")

    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM questions")
    questions = cur.fetchall()

    if request.method == "POST":
        score = 0
        for q in questions:
            if request.form.get(str(q[0])) == decrypt(q[5]):
                score += 1
        return render_template("result.html", score=score)

    decrypted_questions = []
    for q in questions:
        decrypted_questions.append((q[0], decrypt(q[1]), decrypt(q[2]), decrypt(q[3]), decrypt(q[4])))
    return render_template("exam.html", questions=decrypted_questions)

@app.route("/admin", methods=["GET","POST"])
def admin():
    if request.method == "POST":
        q = encrypt(request.form["question"])
        a = encrypt(request.form["option1"])
        b = encrypt(request.form["option2"])
        c = encrypt(request.form["option3"])
        ans = encrypt(request.form["answer"])

        db = get_db()
        cur = db.cursor()
        cur.execute("INSERT INTO questions VALUES (NULL,?,?,?,?,?)",
                    (q,a,b,c,ans))
        db.commit()

    return render_template("admin.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

app.run(debug=True)
