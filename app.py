
from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
import os

app = Flask(__name__)

# Application configuration
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "cyber-shield-development-key-change-before-deployment"
)

# Database configuration
DATABASE = "cyber_shield.db"


# Create database and table

def init_db():
    conn = sqlite3.connect(DATABASE)

    # Existing quiz results table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS quiz_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT,
            score INTEGER,
            total INTEGER,
            percentage REAL,
            performance TEXT,
            submitted_at TEXT
        )
    """)

    # Registered users table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Website notifications table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()



# Initialize database
init_db()

# Homepage
@app.route("/")
def home():
    unread_count = 0
    notifications = []

    if session.get("user_id"):
        conn = sqlite3.connect(DATABASE)
        conn.row_factory = sqlite3.Row

        user_id = session["user_id"]

        unread_count = conn.execute("""
            SELECT COUNT(*)
            FROM notifications
            WHERE user_id = ? AND is_read = 0
        """, (user_id,)).fetchone()[0]

        notifications = conn.execute("""
            SELECT id, title, message, is_read, created_at
            FROM notifications
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 10
        """, (user_id,)).fetchall()

        conn.close()

    return render_template(
        "index.html",
        unread_count=unread_count,
        notifications=notifications
    )


# Phishing message checker
@app.route("/phishing-checker", methods=["GET", "POST"])
def phishing_checker():

    result = None
    message = ""

    if request.method == "POST":

        message = request.form.get("message", "").strip()

        if message:

            text = message.lower()
            score = 0
            warnings = []

            # Check for urgent language
            urgent_words = [
                "immediately", "urgent", "act now",
                "within 24 hours", "blocked", "suspended",
                "expire", "limited time"
            ]

            if any(word in text for word in urgent_words):
                score += 2
                warnings.append(
                    "The message creates urgency or threatens account suspension."
                )

            # Check for sensitive information requests
            sensitive_words = [
                "otp", "password", "pin",
                "cvv", "bank details", "card number"
            ]

            if any(word in text for word in sensitive_words):
                score += 3
                warnings.append(
                    "The message mentions sensitive information such as OTPs, passwords or banking details."
                )

            # Check for suspicious reward language
            reward_words = [
                "you won", "lottery", "prize",
                "claim your reward", "free gift"
            ]

            if any(word in text for word in reward_words):
                score += 2
                warnings.append(
                    "The message uses unexpected prize or reward language."
                )

            # Check for threatening language
            threat_words = [
                "legal action", "arrest",
                "police case", "account will be blocked",
                "pay fine", "immediate payment"
            ]

            if any(word in text for word in threat_words):
                score += 2
                warnings.append(
                    "The message uses threatening or intimidating language."
                )

            # Check for links
            if "http://" in text or "https://" in text or "www." in text:
                score += 2
                warnings.append(
                    "The message contains a web link. Verify the website independently before opening it."
                )

            # Determine risk level
            if score >= 5:
                risk = "High"
                risk_class = "high"

            elif score >= 2:
                risk = "Medium"
                risk_class = "medium"

            else:
                risk = "Low"
                risk_class = "low"

            if not warnings:
                warnings.append(
                    "No warning signs from this basic checklist were detected."
                )

            result = {
                "risk": risk,
                "risk_class": risk_class,
                "score": score,
                "warnings": warnings
            }

        else:
            result = {
                "error": "Please enter a message before analyzing."
            }

    return render_template(
        "phishing.html",
        result=result,
        message=message
    )

# Suspicious URL Checker
@app.route("/url-checker", methods=["GET", "POST"])
def url_checker():

    from urllib.parse import urlsplit
    import ipaddress

    result = None
    entered_url = ""

    if request.method == "POST":

        entered_url = request.form.get("url", "").strip()

        if entered_url:

            score = 0
            warnings = []

            # Add a temporary scheme for URL parsing
            parsed_input = entered_url

            if "://" not in parsed_input:
                parsed_input = "https://" + parsed_input

            try:
                parsed = urlsplit(parsed_input)
                hostname = parsed.hostname
                full_url = entered_url.lower()

                if not hostname:
                    raise ValueError("Invalid website address")

                # Check HTTP connection
                if parsed.scheme.lower() == "http":
                    score += 1
                    warnings.append(
                        "The URL uses HTTP instead of HTTPS. "
                        "The connection may not be encrypted."
                    )

                # Check for IP address as hostname
                try:
                    ipaddress.ip_address(hostname)
                    score += 3
                    warnings.append(
                        "The website uses an IP address instead of "
                        "a normal domain name."
                    )
                except ValueError:
                    pass

                # Check for @ symbol or embedded credentials
                if "@" in parsed.netloc:
                    score += 3
                    warnings.append(
                        "The URL contains an @ symbol in its "
                        "network location, which may hide the "
                        "actual destination."
                    )

                # Check for punycode
                if "xn--" in hostname.lower():
                    score += 2
                    warnings.append(
                        "The domain contains punycode. "
                        "Check carefully for lookalike characters."
                    )

                # Check excessive subdomains
                if hostname.count(".") >= 4:
                    score += 1
                    warnings.append(
                        "The domain contains several subdomains. "
                        "Check the actual registered domain."
                    )

                # Check suspicious words
                suspicious_words = [
                    "login", "verify", "update",
                    "secure", "account", "free",
                    "gift", "claim", "bank"
                ]

                found_words = [
                    word for word in suspicious_words
                    if word in full_url
                ]

                if found_words:
                    score += 1
                    warnings.append(
                        "The URL contains potentially misleading "
                        "words: " + ", ".join(found_words)
                    )

                # Check common URL shorteners
                shorteners = [
                    "bit.ly", "tinyurl.com",
                    "t.co", "is.gd", "cutt.ly"
                ]

                if hostname.lower() in shorteners:
                    score += 1
                    warnings.append(
                        "This is a shortened URL. "
                        "Its final destination is not visible here."
                    )

                # Determine risk level
                if score >= 5:
                    risk = "High"
                    risk_class = "high"

                elif score >= 2:
                    risk = "Medium"
                    risk_class = "medium"

                else:
                    risk = "Low"
                    risk_class = "low"

                if not warnings:
                    warnings.append(
                        "No warning signs from this basic URL "
                        "checklist were detected."
                    )

                result = {
                    "risk": risk,
                    "risk_class": risk_class,
                    "score": score,
                    "warnings": warnings
                }

            except ValueError:
                result = {
                    "error": "Please enter a valid website address."
                }

        else:
            result = {
                "error": "Please enter a URL before analyzing."
            }

    return render_template(
        "url_checker.html",
        result=result,
        entered_url=entered_url
    )

# Digital Arrest Awareness Module
@app.route("/digital-arrest")
def digital_arrest():

    return render_template("digital_arrest.html")

# Malicious Application Awareness Module
@app.route("/malicious-apps")
def malicious_apps():

    return render_template("malicious_apps.html")

# =====================================
# CYBERSECURITY QUIZ MODULE
# =====================================

@app.route("/quiz", methods=["GET", "POST"])
def quiz():

    questions = [
        {
            "question": "What is phishing?",
            "options": [
                "A type of computer hardware",
                "A fraudulent attempt to steal personal information",
                "A method of updating software",
                "A computer programming language"
            ],
            "answer": 1,
            "explanation": "Phishing uses deceptive messages or websites to trick people into revealing sensitive information."
        },
        {
            "question": "What should you do if you receive a suspicious bank message?",
            "options": [
                "Click its link immediately",
                "Share your OTP",
                "Verify it through the bank's official channel",
                "Forward it to everyone"
            ],
            "answer": 2,
            "explanation": "Always verify unexpected bank messages independently through official contact details or the official app."
        },
        {
            "question": "What does OTP stand for?",
            "options": [
                "One Time Password",
                "Online Transfer Process",
                "Open Text Protocol",
                "One Type Program"
            ],
            "answer": 0,
            "explanation": "OTP means One Time Password. Never share it with callers or unknown people."
        },
        {
            "question": "Which URL may deserve extra caution?",
            "options": [
                "A correctly typed official website address",
                "A link with a misleading domain name",
                "A bookmarked website you have verified",
                "A website address you typed yourself"
            ],
            "answer": 1,
            "explanation": "Misleading domains can imitate genuine websites and trick visitors."
        },
        {
            "question": "Does HTTPS guarantee that a website is genuine?",
            "options": [
                "Yes, always",
                "Only on mobile phones",
                "No, it only indicates an encrypted connection",
                "Yes, if the website has a logo"
            ],
            "answer": 2,
            "explanation": "HTTPS protects the connection but does not prove that the website itself is trustworthy."
        },
        {
            "question": "What is a digital arrest scam?",
            "options": [
                "A genuine online court procedure",
                "A scam involving impersonation of law enforcement officials",
                "A computer virus",
                "A method of online shopping"
            ],
            "answer": 1,
            "explanation": "Criminals impersonate officials and use threats or intimidation to demand money or information."
        },
        {
            "question": "Can someone be placed under digital arrest through a video call?",
            "options": [
                "Yes, whenever an officer demands it",
                "Yes, if the call looks official",
                "No, digital arrest is a scam tactic",
                "Only during working hours"
            ],
            "answer": 2,
            "explanation": "There is no legitimate digital-arrest procedure imposed through video calls."
        },
        {
            "question": "Which is the Indian cybercrime financial fraud helpline?",
            "options": [
                "100",
                "1930",
                "101",
                "1098"
            ],
            "answer": 1,
            "explanation": "Call 1930 promptly to report cyber financial fraud in India."
        },
        {
            "question": "What should you do if someone threatens you during a suspicious video call?",
            "options": [
                "Transfer money immediately",
                "Share your bank details",
                "Stay calm, disconnect and independently verify the claim",
                "Follow every instruction"
            ],
            "answer": 2,
            "explanation": "Do not panic or transfer money. Disconnect and verify through official channels."
        },
        {
            "question": "What is a malicious application?",
            "options": [
                "An application designed for harmful or unauthorized activities",
                "A normal calculator app",
                "An operating system update",
                "A trusted application store"
            ],
            "answer": 0,
            "explanation": "Malicious applications may steal information, monitor activity or perform other harmful actions."
        },
        {
            "question": "What is an APK file?",
            "options": [
                "An antivirus subscription",
                "An Android application installation package",
                "A type of password",
                "A Wi-Fi connection"
            ],
            "answer": 1,
            "explanation": "APK is the package format used to distribute and install Android applications."
        },
        {
            "question": "Which permission should be carefully reviewed in an ordinary flashlight app?",
            "options": [
                "Unnecessary access to contacts",
                "Screen brightness",
                "Display colour",
                "Font size"
            ],
            "answer": 0,
            "explanation": "Contact access is generally unrelated to a flashlight's basic function."
        },
        {
            "question": "Where should you preferably download mobile applications?",
            "options": [
                "Unknown links in messages",
                "Random websites",
                "Trusted official app stores",
                "Unverified file-sharing groups"
            ],
            "answer": 2,
            "explanation": "Prefer trusted app stores and verify the developer, reviews and permissions."
        },
        {
            "question": "What should you do if you suspect a harmful application is installed?",
            "options": [
                "Give it more permissions",
                "Review permissions and remove it if appropriate",
                "Share its installation file",
                "Ignore all warning signs"
            ],
            "answer": 1,
            "explanation": "Review its access, uninstall it if appropriate and use a trusted security tool."
        },
        {
            "question": "Which is a good general cybersecurity practice?",
            "options": [
                "Reuse the same password everywhere",
                "Share OTPs with callers",
                "Click every unknown link",
                "Use strong unique passwords and enable MFA"
            ],
            "answer": 3,
            "explanation": "Strong unique passwords and multi-factor authentication help protect online accounts."
        }
    ]

    result = None

    if request.method == "POST":

        score = 0
        review = []

        for i, question in enumerate(questions):

            selected = request.form.get(f"q{i}")

            try:
                selected_index = int(selected)
            except (TypeError, ValueError):
                selected_index = -1

            correct_index = question["answer"]

            is_correct = selected_index == correct_index

            if is_correct:
                score += 1

            review.append({
                "question": question["question"],
                "selected": (
                    question["options"][selected_index]
                    if 0 <= selected_index < len(question["options"])
                    else "Not answered"
                ),
                "correct": question["options"][correct_index],
                "is_correct": is_correct,
                "explanation": question["explanation"]
            })

        percentage = round((score / len(questions)) * 100)

        
        if percentage >= 80:
            performance = "Excellent"
            performance_message = "Great work! You have strong cybersecurity awareness."

        elif percentage >= 60:
            performance = "Good"
            performance_message = "Good effort! Review the explanations to improve further."

        else:
            performance = "Needs Improvement"
            performance_message = "Keep learning! Review the awareness modules and try again."

        # Create the quiz result
        result = {
            "score": score,
            "total": len(questions),
            "percentage": percentage,
            "performance": performance,
            "message": performance_message,
            "review": review
        }

        # Save quiz result in database
        student_name = request.form.get("student_name", "Anonymous").strip()

        if not student_name:
            student_name = "Anonymous"

        conn = sqlite3.connect(DATABASE)

        conn.execute("""
            INSERT INTO quiz_results
            (student_name, score, total, percentage, performance, submitted_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            student_name,
            score,
            len(questions),
            percentage,
            performance,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()

    return render_template(
        "quiz.html",
        questions=questions,
        result=result
    )

@app.route("/leaderboard")
def leaderboard():

    conn = sqlite3.connect("cyber_shield.db")
    conn.row_factory = sqlite3.Row

    students = conn.execute("""
        SELECT student_name, score, total, percentage, performance, submitted_at
        FROM quiz_results
        ORDER BY percentage DESC, score DESC
    """).fetchall()

    conn.close()

    return render_template(
        "leaderboard.html",
        students=students
    )

# =====================================
# USER REGISTRATION
# =====================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if session.get("user_id"):
        return redirect(url_for("home"))

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm_password:
            flash("Please fill in all the fields.", "error")
            return render_template("register.html")

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        conn = sqlite3.connect(DATABASE)

        existing_user = conn.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if existing_user:
            conn.close()
            flash("This email is already registered. Please log in.", "error")
            return render_template("register.html")

        hashed_password = generate_password_hash(password)

        cursor = conn.execute("""
            INSERT INTO users (name, email, password, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            name,
            email,
            hashed_password,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        user_id = cursor.lastrowid

        # Create a welcome notification
        conn.execute("""
            INSERT INTO notifications
            (user_id, title, message, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            user_id,
            "Welcome to Cyber Shield!",
            "Your account has been created successfully. Start exploring our cybersecurity modules!",
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()

        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# =====================================
# USER LOGIN
# =====================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("user_id"):
        return redirect(url_for("home"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = sqlite3.connect(DATABASE)

        user = conn.execute("""
            SELECT id, name, email, password
            FROM users
            WHERE email = ?
        """, (email,)).fetchone()

        conn.close()

        if user and check_password_hash(user[3], password):

            session["user_id"] = user[0]
            session["user_name"] = user[1]

            flash("Login successful! Welcome to Cyber Shield.", "success")
            return redirect(url_for("home"))

        flash("Invalid email address or password.", "error")

    return render_template("login.html")

# =====================================
# USER LOGOUT
# =====================================

@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out successfully.", "success")

    return redirect(url_for("home"))


# Mark one notification as read
@app.route("/notifications/mark-read/<int:notification_id>", methods=["POST"])
def mark_notification_read(notification_id):

    if not session.get("user_id"):
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)

    conn.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE id = ? AND user_id = ?
    """, (notification_id, session["user_id"]))

    conn.commit()
    conn.close()

    return redirect(url_for("home"))


# Mark all notifications as read
@app.route("/notifications/mark-all-read", methods=["POST"])
def mark_all_notifications_read():

    if not session.get("user_id"):
        return redirect(url_for("login"))

    conn = sqlite3.connect(DATABASE)

    conn.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = ?
    """, (session["user_id"],))

    conn.commit()
    conn.close()

    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)