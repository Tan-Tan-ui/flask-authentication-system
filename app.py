from flask import Flask, render_template, url_for, flash, session, request, redirect
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from database import get_connected
import os

load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods = ['GET','POST'])
def register():
    if request.method == "POST":
        name = request.form.get("name").strip().lower()
        email = request.form.get("email").strip().lower()
        address = request.form.get("address")
        password = request.form.get("password")
        confirm_password = request.form.get("confirm_password")

        if not name or not address or not email or not password or not confirm_password:
            flash("please fill all fields", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("password must contain 8 characters and above", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("password did not match", "error")
            return render_template("register.html")

        connection = None
        cursor = None

        try:
            connection = get_connected()
            cursor = connection.cursor()

            hashed_password = generate_password_hash(password)

            cursor.execute(
                """SELECT id FROM user where email = %s""",
                (email,)
            )

            if cursor.fetchone():
                flash("This email is already registered", "error")
                return render_template("register.html")

            cursor.execute(
                """INSERT INTO user (name, email, address, password) VALUES (%s, %s, %s, %s)""",
                (name, email, address, hashed_password)
            )

            connection.commit()

            flash("successfully registered!", "success")
            return redirect(url_for("login"))

        except Exception as e:
            app.logger.exception("registration failed")

            if connection is not None and connection.is_connected():
                flash(f"Something went wrong please try again {e}", "error")
                return render_template("register.html"), 500

        finally:

            if cursor is not None:
                cursor.close()

            if connection is not None and connection.is_connected():
                connection.close()

    return render_template("register.html")

@app.route("/login", methods = ['GET', 'POST'])
def login():
    if request.method == "POST":
        email = request.form.get("email").strip().lower()
        password = request.form.get("password")

        if not email or not password:
            flash("Please fill all fields.", "error")
            return render_template("login.html")

        connection = None
        cursor = None

        try:
            connection = get_connected()
            cursor = connection.cursor()

            cursor.execute(
                "SELECT * FROM user WHERE email = (%s)",
                (email,)
            )

            user = cursor.fetchone()
            if user and check_password_hash(user[4], password):

                session.clear()
                session["id"] = user[0]
                session["name"] = user[1]
                session["email"] = user[2]
                session["address"] = user[3]

                flash("You are successfully logged in", "success")
                return redirect(url_for("dashboard"))
            else:
                flash("Invalid name or password.", "error")
                return render_template("login.html")

        except Exception as e:
            app.logger.exception("Login failed.")

            if connection is not None and connection.is_connected():
                flash(f"Something went wrong please try again. {e}", "error")
                return render_template("login.html"), 500

        finally:

            if cursor is not None:
                cursor.close()

            if connection is not None and connection.is_connected():
                connection.close()

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/logout")
def logout():
    return redirect(url_for("login"))

if __name__ == '__main__':
    app.run(debug=True)