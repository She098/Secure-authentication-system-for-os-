from flask import Flask, render_template, request, jsonify, session, redirect
import random
import smtplib
import sqlite3
import time
from email.mime.text import MIMEText
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "supersecretkey123"

EMAIL_ADDRESS = "projectos866@gmail.com"
EMAIL_PASSWORD = "dotrigweultitkkj"  # no spaces

OTP_EXPIRY_SECONDS = 60
signup_otps = {}


def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            password TEXT
        )
    """)
    conn.commit()
    conn.close()


init_db()


def send_email_otp(receiver_email, otp):
    try:
        msg = MIMEText(f"Your Signup OTP is: {otp}. It is valid for 60 seconds.")
        msg["Subject"] = "Signup OTP Verification"
        msg["From"] = EMAIL_ADDRESS
        msg["To"] = receiver_email

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            server.sendmail(EMAIL_ADDRESS, receiver_email, msg.as_string())

        return True
    except Exception as e:
        print("EMAIL ERROR:", e)
        return False


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/signup-page")
def signup_page():
    return render_template("signup.html")


@app.route("/send-signup-otp", methods=["POST"])
def send_signup_otp():
    data = request.json
    email = data.get("email")

    if not email:
        return jsonify({"message": "Enter email"}), 400

    otp = str(random.randint(100000, 999999))
    signup_otps[email] = {
        "otp": otp,
        "time": time.time()
    }

    if send_email_otp(email, otp):
        return jsonify({"message": f"OTP sent to {email}"})

    return jsonify({"message": "Email sending failed. Check App Password."}), 500


@app.route("/complete-signup", methods=["POST"])
def complete_signup():
    data = request.json

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    otp = data.get("otp")

    if not all([name, email, password, otp]):
        return jsonify({"message": "All fields required"}), 400

    if email not in signup_otps:
        return jsonify({"message": "Please request OTP first"}), 400

    saved_otp = signup_otps[email]["otp"]
    otp_time = signup_otps[email]["time"]

    if time.time() - otp_time > OTP_EXPIRY_SECONDS:
        del signup_otps[email]
        return jsonify({"message": "OTP expired. Please resend OTP"}), 401

    if saved_otp == otp:
        hashed_password = generate_password_hash(password)

        conn = sqlite3.connect("users.db")
        cursor = conn.cursor()

        cursor.execute("SELECT email FROM users WHERE email=?", (email,))
        existing_user = cursor.fetchone()

        if existing_user:
            cursor.execute(
                "UPDATE users SET name=?, password=? WHERE email=?",
                (name, hashed_password, email)
            )
        else:
            cursor.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, hashed_password)
            )

        conn.commit()
        conn.close()

        del signup_otps[email]

        return jsonify({"message": "Signup successful"})

    return jsonify({"message": "Invalid OTP"}), 401


@app.route("/login", methods=["POST"])
def login():
    data = request.json

    email = data.get("email")
    password = data.get("password")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT name, password FROM users WHERE email=?", (email,))
    user = cursor.fetchone()
    conn.close()

    if user and check_password_hash(user[1], password):
        session["user"] = email
        return jsonify({"message": "Login successful"})

    return jsonify({"message": "Invalid email or password"}), 401


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")

    email = session["user"]

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM users WHERE email=?", (email,))
    user = cursor.fetchone()
    conn.close()

    return render_template("dashboard.html", name=user[0], email=email)


@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True)