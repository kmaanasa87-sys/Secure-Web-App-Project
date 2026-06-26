import os
import sqlite3
import re
from flask import Flask, render_template, redirect, url_for, session, flash, request
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, Length

app = Flask(__name__)

# SECURITY: Strong secret key for signing session cookies and CSRF tokens
app.config['SECRET_KEY'] = os.urandom(24)

# SECURITY: Session cookie protections
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # Prevents XSS from reading session cookies
    SESSION_COOKIE_SAMESITE='Lax',  # Protects against CSRF attacks
    PERMANENT_SESSION_LIFETIME=600  # Session expires after 10 minutes of inactivity
)

DATABASE = 'database.db'

# Database initialization
def init_db():
    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        conn.commit()

# SECURITY: Input Validation Forms via Flask-WTF
class SignupForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8, max=64)])
    submit = SubmitField('Sign Up')

class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

# Custom Password Strength Validator
def is_password_strong(password):
    # Requires 1 uppercase, 1 lowercase, 1 digit, and 1 special character
    if len(password) < 8:
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    if not re.search(r"[_@$#!%*?&]", password):
        return False
    return True

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    form = SignupForm()
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data
        
        if not is_password_strong(password):
            flash('Password must contain at least 8 characters, including uppercase, lowercase, numbers, and special characters.', 'danger')
            return render_template('signup.html', form=form)

        # SECURITY: Securely hash the password before saving
        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')

        try:
            with sqlite3.connect(DATABASE) as conn:
                cursor = conn.cursor()
                # SECURITY: Parameterized query completely eliminates SQL Injection risk
                cursor.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, hashed_password))
                conn.commit()
            flash('Account created successfully! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Email already registered.', 'danger')
            
    return render_template('signup.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data

        with sqlite3.connect(DATABASE) as conn:
            cursor = conn.cursor()
            # SECURITY: Parameterized query to prevent SQL Injection
            cursor.execute("SELECT password_hash FROM users WHERE email = ?", (email,))
            user = cursor.fetchone()

        # SECURITY: Verifying the hashed password (constant-time verification prevents timing attacks)
        if user and check_password_hash(user[0], password):
            session.clear() # Clear any existing session data
            session['user'] = email  # Establish secure session
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid email or password.', 'danger')

    return render_template('login.html', form=form)

@app.route('/dashboard')
def dashboard():
    # SECURITY: Access Control / Authentication Check
    if 'user' not in session:
        flash('Please log in to access this page.', 'danger')
        return redirect(url_for('login'))
    return render_template('dashboard.html', user=session['user'])

@app.route('/logout')
def logout():
    session.clear()  # Destroy the session securely
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(debug=True)