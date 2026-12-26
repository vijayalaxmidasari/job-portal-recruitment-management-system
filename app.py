from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import ssl
import uuid

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
import mysql.connector
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db_connection, load_env_file

load_env_file()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PRIVATE_UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
LEGACY_UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')


def _env_bool(name, default=False):
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ('1', 'true', 'yes', 'on')


app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.config['UPLOAD_FOLDER'] = PRIVATE_UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5 MB max upload size
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = _env_bool('SESSION_COOKIE_SECURE', False)
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)

EMAIL_PATTERN = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
PHONE_PATTERN = re.compile(r'^[0-9+\-\s()]{7,15}$')
REGISTER_ROLES = ('job seeker', 'recruiter')
ALLOWED_ROLES = ('job seeker', 'recruiter', 'admin')
DB_ROLE_MAP = {
    'job seeker': 'job_seeker',
    'recruiter': 'recruiter',
    'admin': 'admin',
}
ALLOWED_STATUSES = ('Pending', 'Shortlisted', 'Rejected', 'Selected')
STATE_CHANGING_METHODS = ('POST', 'PUT', 'PATCH', 'DELETE')
PDF_MAGIC_BYTES = b'%PDF-'
RESET_COOLDOWN_SECONDS = 60
GENERIC_RESET_MESSAGE = (
    'If an active account matches that email address, '
    'a password reset link has been sent.'
)


def _utc_now_naive():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _hash_reset_token(raw_token):
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


def _get_reset_expiry_minutes():
    raw = os.environ.get('RESET_TOKEN_EXPIRY_MINUTES', '30').strip()
    try:
        minutes = int(raw)
    except ValueError:
        return 30
    return max(5, min(minutes, 1440))


def _build_reset_url(raw_token):
    base_url = os.environ.get('APP_BASE_URL', '').strip().rstrip('/')
    path = url_for('reset_password', token=raw_token)
    if base_url:
        return f'{base_url}{path}'
    return url_for('reset_password', token=raw_token, _external=True)


def _send_password_reset_email(recipient_email, recipient_name, reset_url, expiry_minutes):
    mail_host = os.environ.get('MAIL_HOST', '').strip()
    mail_username = os.environ.get('MAIL_USERNAME', '').strip()
    mail_password = os.environ.get('MAIL_PASSWORD', '')
    mail_from = os.environ.get('MAIL_FROM', '').strip() or mail_username

    if not mail_host or not mail_username or not mail_password or not mail_from:
        return False

    try:
        mail_port = int(os.environ.get('MAIL_PORT', '587').strip())
    except ValueError:
        mail_port = 587

    use_ssl = _env_bool('MAIL_USE_SSL', False)
    use_tls = _env_bool('MAIL_USE_TLS', not use_ssl)

    message = EmailMessage()
    message['Subject'] = 'JobPortal - Password Reset Request'
    message['From'] = mail_from
    message['To'] = recipient_email
    message.set_content(
        f'Hello {recipient_name},\n\n'
        'We received a request to reset your JobPortal password.\n'
        f'Use the link below within {expiry_minutes} minutes to choose a new password:\n\n'
        f'{reset_url}\n\n'
        'If you did not request a password reset, you can safely ignore this email.\n\n'
        '— JobPortal Team'
    )

    try:
        ssl_context = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(mail_host, mail_port, timeout=10, context=ssl_context) as server:
                server.login(mail_username, mail_password)
                server.send_message(message)
        else:
            with smtplib.SMTP(mail_host, mail_port, timeout=10) as server:
                if use_tls:
                    server.starttls(context=ssl_context)
                server.login(mail_username, mail_password)
                server.send_message(message)
        return True
    except (smtplib.SMTPException, OSError):
        return False


def _normalize_role(raw_role):
    return (raw_role or '').strip().lower().replace('_', ' ')


def _dashboard_endpoint_for_role(role):
    if role == 'recruiter':
        return 'recruiter_dashboard'
    if role == 'admin':
        return 'admin_dashboard'
    return 'dashboard'


def admin_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Admin access is required to view this page.', 'error')
            return render_template('index.html'), 403
        return view_func(*args, **kwargs)
    return wrapped


def _count_active_admins(cursor):
    cursor.execute(
        """SELECT COUNT(*) AS cnt FROM users
        WHERE LOWER(TRIM(role)) = 'admin' AND is_active = 1"""
    )
    row = cursor.fetchone()
    if isinstance(row, dict):
        return int(row['cnt'])
    return int(row[0])


def _sanitize_notification_link(link):
    if not link:
        return None
    clean = str(link).strip()
    if not clean.startswith('/') or clean.startswith('//'):
        return None
    return clean[:255]


def _create_notification(cursor, user_id, category, title, message, link=None):
    safe_category = str(category or 'system').strip()[:40]
    safe_title = str(title or 'Notification').strip()[:150]
    safe_message = str(message or '').strip()[:500]
    safe_link = _sanitize_notification_link(link)
    cursor.execute(
        """INSERT INTO notifications
        (user_id, category, title, message, link, is_read)
        VALUES (%s, %s, %s, %s, %s, 0)""",
        (user_id, safe_category, safe_title, safe_message, safe_link),
    )


def _notify_active_admins(cursor, category, title, message, link=None):
    cursor.execute(
        """SELECT id FROM users
        WHERE LOWER(TRIM(role)) = 'admin' AND is_active = 1"""
    )
    rows = cursor.fetchall()
    admin_ids = [r['id'] if isinstance(r, dict) else r[0] for r in rows]
    for admin_id in admin_ids:
        _create_notification(cursor, admin_id, category, title, message, link)


def generate_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


@app.context_processor
def inject_csrf_token():
    unread_count = 0
    if 'user_id' in session:
        try:
            with get_db_cursor(dictionary=True) as (_connection, cursor):
                cursor.execute(
                    """SELECT COUNT(*) AS cnt FROM notifications
                    WHERE user_id = %s AND is_read = 0""",
                    (session['user_id'],),
                )
                row = cursor.fetchone()
                unread_count = int(row['cnt']) if row else 0
        except mysql.connector.Error:
            unread_count = 0
    return {
        'csrf_token': generate_csrf_token,
        'unread_notifications_count': unread_count,
    }


@app.before_request
def security_checks():
    # Block direct unauthenticated/public access to legacy uploaded resumes
    if request.path.startswith('/static/uploads/') or request.path == '/static/uploads':
        abort(403)

    # Invalidate sessions immediately if an account was deactivated/deleted, and sync role changes
    if 'user_id' in session and request.endpoint not in ('static', 'logout'):
        try:
            with get_db_cursor(dictionary=True) as (_connection, cursor):
                cursor.execute(
                    "SELECT name, role, is_active FROM users WHERE id = %s LIMIT 1",
                    (session['user_id'],),
                )
                account = cursor.fetchone()
        except mysql.connector.Error:
            account = None
        else:
            if not account or not account.get('is_active'):
                session.clear()
                flash('Your account is inactive or unavailable. Please contact an administrator.', 'error')
                return redirect(url_for('login'))

            db_role = _normalize_role(account.get('role'))
            if db_role not in ALLOWED_ROLES:
                session.clear()
                flash('Invalid user role assigned to this account.', 'error')
                return redirect(url_for('login'))

            session['role'] = db_role
            session['user_name'] = account['name']

    # Lightweight session-based CSRF protection on state-changing requests
    if request.method in STATE_CHANGING_METHODS:
        expected = session.get('_csrf_token')
        submitted = (
            request.form.get('csrf_token')
            or request.headers.get('X-CSRFToken')
            or ''
        )
        if not expected or not submitted or not hmac.compare_digest(expected, submitted):
            flash('Invalid or expired security token. Please try again.', 'error')
            return render_template('index.html'), 400


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    if request.endpoint == 'reset_password':
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store, private'
    else:
        response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
        if request.endpoint == 'forgot_password':
            response.headers['Cache-Control'] = 'no-store, private'
    return response


@app.errorhandler(413)
def handle_file_too_large(_error):
    flash('Uploaded file is too large. Maximum allowed size is 5 MB.', 'error')
    if session.get('role') == 'job seeker':
        return render_template('profile.html', profile=None), 413
    return render_template('index.html'), 413


@contextmanager
def get_db_cursor(dictionary=False):
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=dictionary, buffered=True)
        yield connection, cursor
    finally:
        if cursor is not None:
            cursor.close()
        if connection is not None and connection.is_connected():
            connection.close()


def _is_valid_pdf(file_storage):
    filename = file_storage.filename or ''
    if not filename.lower().endswith('.pdf'):
        return False
    stream = file_storage.stream
    pos = stream.tell()
    try:
        header = stream.read(len(PDF_MAGIC_BYTES))
    finally:
        stream.seek(pos)
    return header == PDF_MAGIC_BYTES


def _safe_resolve_resume(filename):
    if not filename:
        return None
    clean_name = os.path.basename(filename)
    if clean_name != filename or not clean_name.lower().endswith('.pdf'):
        return None
    for folder in (PRIVATE_UPLOAD_FOLDER, LEGACY_UPLOAD_FOLDER):
        folder_real = os.path.realpath(folder)
        candidate = os.path.realpath(os.path.join(folder, clean_name))
        if os.path.commonpath([folder_real, candidate]) == folder_real and os.path.isfile(candidate):
            return candidate
    return None


def _remove_replaced_private_resume(old_filename, user_id):
    """Remove a superseded private upload owned by this user; never touch legacy files."""
    if not old_filename:
        return
    clean_name = os.path.basename(old_filename)
    expected_prefix = f'user_{user_id}_'
    if clean_name != old_filename or not clean_name.startswith(expected_prefix):
        return
    folder_real = os.path.realpath(PRIVATE_UPLOAD_FOLDER)
    candidate = os.path.realpath(os.path.join(PRIVATE_UPLOAD_FOLDER, clean_name))
    if os.path.commonpath([folder_real, candidate]) == folder_real and os.path.isfile(candidate):
        try:
            os.remove(candidate)
        except OSError:
            pass


def _validate_job_fields(form):
    job_title = form.get('job_title', '').strip()
    company = form.get('company', '').strip()
    location = form.get('location', '').strip()
    salary = form.get('salary', '').strip()
    description = form.get('description', '').strip()

    errors = []
    if not job_title:
        errors.append('Job title is required.')
    elif len(job_title) > 100:
        errors.append('Job title must be 100 characters or fewer.')

    if not company:
        errors.append('Company name is required.')
    elif len(company) > 100:
        errors.append('Company name must be 100 characters or fewer.')

    if not location:
        errors.append('Location is required.')
    elif len(location) > 100:
        errors.append('Location must be 100 characters or fewer.')

    if not salary:
        errors.append('Salary is required.')
    elif len(salary) > 50:
        errors.append('Salary must be 50 characters or fewer.')

    if not description:
        errors.append('Job description is required.')

    data = {
        'job_title': job_title,
        'company': company,
        'location': location,
        'salary': salary,
        'description': description,
    }
    return data, errors


# HOME PAGE
@app.route('/')
def home():
    return render_template('index.html')


# REGISTER
@app.route('/register', methods=['GET', 'POST'])
def register():
    form_data = {'name': '', 'email': '', 'role': 'job_seeker'}

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        raw_role = request.form.get('role', '').strip().lower()
        role = raw_role.replace('_', ' ')

        form_data = {'name': name, 'email': email, 'role': raw_role or 'job_seeker'}

        if not name:
            flash('Full name is required.', 'error')
            return render_template('register.html', form_data=form_data), 400
        if len(name) > 100:
            flash('Full name must be 100 characters or fewer.', 'error')
            return render_template('register.html', form_data=form_data), 400
        if not email or len(email) > 100 or not EMAIL_PATTERN.match(email):
            flash('Please enter a valid email address (100 characters or fewer).', 'error')
            return render_template('register.html', form_data=form_data), 400
        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'error')
            return render_template('register.html', form_data=form_data), 400
        if role not in REGISTER_ROLES:
            flash('Invalid user role selected.', 'error')
            return render_template('register.html', form_data=form_data), 400

        db_role = DB_ROLE_MAP[role]
        hashed_password = generate_password_hash(password)

        try:
            with get_db_cursor() as (connection, cursor):
                cursor.execute(
                    """INSERT INTO users
                    (name, email, password, role, is_active)
                    VALUES (%s, %s, %s, %s, 1)""",
                    (name, email, hashed_password, db_role),
                )
                _notify_active_admins(
                    cursor,
                    'user',
                    'New User Registered',
                    f'{name} registered as a {role.title()}.',
                    '/admin/users',
                )
                connection.commit()
        except mysql.connector.IntegrityError:
            flash('An account with this email already exists. Please log in instead.', 'error')
            return render_template('register.html', form_data=form_data), 409
        except mysql.connector.Error:
            flash('A database error occurred while creating your account. Please try again.', 'error')
            return render_template('register.html', form_data=form_data), 500

        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html', form_data=form_data)


# LOGIN
@app.route('/login', methods=['GET', 'POST'])
def login():
    email = ''
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        if not email or not password:
            flash('Please enter both email and password.', 'error')
            return render_template('login.html', email=email), 400

        try:
            with get_db_cursor(dictionary=True) as (_connection, cursor):
                cursor.execute(
                    "SELECT * FROM users WHERE email = %s",
                    (email,),
                )
                user = cursor.fetchone()
        except mysql.connector.Error:
            flash('A database error occurred while logging in. Please try again.', 'error')
            return render_template('login.html', email=email), 500

        if user and check_password_hash(user['password'], password):
            if not user.get('is_active', 1):
                flash('Your account has been deactivated. Please contact an administrator.', 'error')
                return render_template('login.html', email=email), 403

            user_role = _normalize_role(user['role'])

            if user_role not in ALLOWED_ROLES:
                flash('Invalid user role assigned to this account.', 'error')
                return render_template('login.html', email=email), 403

            session.clear()
            session.permanent = True
            session['user_id'] = user['id']
            session['user_name'] = user['name']
            session['role'] = user_role
            generate_csrf_token()

            return redirect(url_for(_dashboard_endpoint_for_role(user_role)))

        flash('Invalid email or password.', 'error')
        return render_template('login.html', email=email), 401

    return render_template('login.html', email=email)


# FORGOT PASSWORD
@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    email = ''
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        if not email or len(email) > 100 or not EMAIL_PATTERN.match(email):
            flash('Please enter a valid email address.', 'error')
            return render_template('forgot_password.html', email=email), 400

        token_to_send = None
        recipient_name = None
        recipient_email = None
        expiry_minutes = _get_reset_expiry_minutes()

        try:
            with get_db_cursor(dictionary=True) as (connection, cursor):
                cursor.execute(
                    """SELECT id, name, email, is_active
                    FROM users
                    WHERE email = %s
                    LIMIT 1""",
                    (email,),
                )
                user = cursor.fetchone()

                if user and user.get('is_active'):
                    utc_now = _utc_now_naive()
                    cooldown_threshold = (
                        utc_now
                        + timedelta(minutes=expiry_minutes)
                        - timedelta(seconds=RESET_COOLDOWN_SECONDS)
                    )
                    cursor.execute(
                        """SELECT id FROM password_reset_tokens
                        WHERE user_id = %s
                        AND used_at IS NULL
                        AND expires_at > %s
                        LIMIT 1""",
                        (user['id'], cooldown_threshold),
                    )
                    if not cursor.fetchone():
                        cursor.execute(
                            """UPDATE password_reset_tokens
                            SET used_at = %s
                            WHERE user_id = %s AND used_at IS NULL""",
                            (utc_now, user['id']),
                        )
                        raw_token = secrets.token_urlsafe(32)
                        token_hash = _hash_reset_token(raw_token)
                        expires_at = utc_now + timedelta(minutes=expiry_minutes)
                        cursor.execute(
                            """INSERT INTO password_reset_tokens
                            (user_id, token_hash, expires_at)
                            VALUES (%s, %s, %s)""",
                            (user['id'], token_hash, expires_at),
                        )
                        connection.commit()
                        token_to_send = raw_token
                        recipient_name = user['name']
                        recipient_email = user['email']
        except mysql.connector.Error:
            pass

        if token_to_send and recipient_email:
            reset_url = _build_reset_url(token_to_send)
            _send_password_reset_email(
                recipient_email,
                recipient_name,
                reset_url,
                expiry_minutes,
            )

        flash(GENERIC_RESET_MESSAGE, 'success')
        return redirect(url_for('forgot_password'))

    return render_template('forgot_password.html', email=email)


# RESET PASSWORD
@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    token_hash = _hash_reset_token(token)
    utc_now = _utc_now_naive()

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                """SELECT t.id AS token_id, t.user_id, u.role, u.is_active
                FROM password_reset_tokens t
                JOIN users u ON t.user_id = u.id
                WHERE t.token_hash = %s
                  AND t.used_at IS NULL
                  AND t.expires_at > %s
                  AND u.is_active = 1
                LIMIT 1""",
                (token_hash, utc_now),
            )
            token_row = cursor.fetchone()

            if not token_row:
                flash(
                    'This password reset link is invalid or has expired. '
                    'Please request a new one.',
                    'error',
                )
                return redirect(url_for('forgot_password'))

            min_length = 8 if _normalize_role(token_row['role']) == 'admin' else 6

            if request.method == 'POST':
                password = request.form.get('password', '')
                confirm_password = request.form.get('confirm_password', '')

                if len(password) < min_length:
                    flash(
                        f'Password must be at least {min_length} characters long.',
                        'error',
                    )
                    return render_template(
                        'reset_password.html',
                        token=token,
                        min_length=min_length,
                    ), 400

                if password != confirm_password:
                    flash('Passwords do not match. Please try again.', 'error')
                    return render_template(
                        'reset_password.html',
                        token=token,
                        min_length=min_length,
                    ), 400

                now_ts = _utc_now_naive()
                # Atomically claim this token first to prevent replay races
                cursor.execute(
                    """UPDATE password_reset_tokens
                    SET used_at = %s
                    WHERE id = %s
                      AND used_at IS NULL
                      AND expires_at > %s""",
                    (now_ts, token_row['token_id'], now_ts),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    flash(
                        'This password reset link is invalid or has expired. '
                        'Please request a new one.',
                        'error',
                    )
                    return redirect(url_for('forgot_password'))

                # Invalidate any other unused reset tokens for this user
                cursor.execute(
                    """UPDATE password_reset_tokens
                    SET used_at = %s
                    WHERE user_id = %s AND used_at IS NULL""",
                    (now_ts, token_row['user_id']),
                )

                hashed_password = generate_password_hash(password)
                cursor.execute(
                    """UPDATE users
                    SET password = %s
                    WHERE id = %s AND is_active = 1""",
                    (hashed_password, token_row['user_id']),
                )
                if cursor.rowcount != 1:
                    connection.rollback()
                    flash(
                        'Unable to reset password for this account. '
                        'Please request a new link.',
                        'error',
                    )
                    return redirect(url_for('forgot_password'))

                connection.commit()
                session.clear()
                flash(
                    'Your password has been reset successfully. '
                    'Please log in with your new password.',
                    'success',
                )
                return redirect(url_for('login'))
    except mysql.connector.Error:
        flash('A database error occurred while resetting your password. Please try again.', 'error')
        return redirect(url_for('forgot_password'))

    return render_template('reset_password.html', token=token, min_length=min_length)


# JOB SEEKER DASHBOARD
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session or session.get('role') != 'job seeker':
        return redirect(url_for('login'))

    return render_template('dashboard.html', name=session.get('user_name', 'User'))


# RECRUITER DASHBOARD
@app.route('/recruiter_dashboard')
def recruiter_dashboard():
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    return render_template('recruiter_dashboard.html', name=session.get('user_name', 'User'))


# POST NEW JOB
@app.route('/post_job', methods=['GET', 'POST'])
def post_job():
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    form_data = {
        'job_title': '',
        'company': '',
        'location': '',
        'salary': '',
        'description': '',
    }

    if request.method == 'POST':
        form_data, errors = _validate_job_fields(request.form)
        if errors:
            for err in errors:
                flash(err, 'error')
            return render_template('post_job.html', form_data=form_data), 400

        try:
            with get_db_cursor() as (connection, cursor):
                cursor.execute(
                    """INSERT INTO jobs
                    (recruiter_id, job_title, company, location, salary, description)
                    VALUES (%s, %s, %s, %s, %s, %s)""",
                    (
                        session['user_id'],
                        form_data['job_title'],
                        form_data['company'],
                        form_data['location'],
                        form_data['salary'],
                        form_data['description'],
                    ),
                )
                recruiter_name = session.get('user_name', 'A recruiter')
                _notify_active_admins(
                    cursor,
                    'job',
                    'New Job Posted',
                    f'{recruiter_name} posted "{form_data["job_title"]}" at {form_data["company"]}.',
                    '/admin/jobs',
                )
                connection.commit()
        except mysql.connector.Error:
            flash('A database error occurred while posting the job. Please try again.', 'error')
            return render_template('post_job.html', form_data=form_data), 500

        flash('Job posted successfully!', 'success')
        return redirect(url_for('manage_jobs'))

    return render_template('post_job.html', form_data=form_data)


# MANAGE JOBS
@app.route('/manage_jobs')
def manage_jobs():
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    jobs_list = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                """SELECT * FROM jobs
                WHERE recruiter_id = %s
                ORDER BY created_at DESC""",
                (session['user_id'],),
            )
            jobs_list = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load your jobs right now. Please try again.', 'error')

    return render_template('manage_jobs.html', jobs=jobs_list)


# EDIT JOB
@app.route('/edit_job/<int:job_id>', methods=['GET', 'POST'])
def edit_job(job_id):
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                """SELECT * FROM jobs
                WHERE id = %s AND recruiter_id = %s""",
                (job_id, session['user_id']),
            )
            job = cursor.fetchone()

            if not job:
                flash('Job not found.', 'error')
                return redirect(url_for('manage_jobs'))

            if request.method == 'POST':
                form_data, errors = _validate_job_fields(request.form)
                if errors:
                    for err in errors:
                        flash(err, 'error')
                    updated_job = dict(job)
                    updated_job.update(form_data)
                    return render_template('edit_job.html', job=updated_job), 400

                cursor.execute(
                    """UPDATE jobs
                    SET job_title = %s,
                        company = %s,
                        location = %s,
                        salary = %s,
                        description = %s
                    WHERE id = %s AND recruiter_id = %s""",
                    (
                        form_data['job_title'],
                        form_data['company'],
                        form_data['location'],
                        form_data['salary'],
                        form_data['description'],
                        job_id,
                        session['user_id'],
                    ),
                )
                connection.commit()
                flash('Job updated successfully!', 'success')
                return redirect(url_for('manage_jobs'))
    except mysql.connector.Error:
        flash('A database error occurred while editing the job. Please try again.', 'error')
        return redirect(url_for('manage_jobs'))

    return render_template('edit_job.html', job=job)


# DELETE JOB
@app.route('/delete_job/<int:job_id>', methods=['POST'])
def delete_job(job_id):
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    try:
        with get_db_cursor() as (connection, cursor):
            cursor.execute(
                "DELETE FROM jobs WHERE id = %s AND recruiter_id = %s",
                (job_id, session['user_id']),
            )
            deleted = cursor.rowcount
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while deleting the job. Please try again.', 'error')
        return redirect(url_for('manage_jobs'))

    if deleted:
        flash('Job deleted successfully.', 'success')
    else:
        flash('Job not found or already deleted.', 'error')

    return redirect(url_for('manage_jobs'))


# FIND AND SEARCH JOBS
@app.route('/jobs')
def jobs():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    keyword = request.args.get('keyword', '').strip()
    location = request.args.get('location', '').strip()
    role = session.get('role')

    jobs_list = []
    applied_job_ids = set()

    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            query = "SELECT * FROM jobs WHERE 1=1"
            values = []

            if keyword:
                query += " AND (job_title LIKE %s OR company LIKE %s OR description LIKE %s)"
                like_kw = f'%{keyword}%'
                values.extend([like_kw, like_kw, like_kw])

            if location:
                query += " AND location LIKE %s"
                values.append(f'%{location}%')

            query += " ORDER BY created_at DESC"

            cursor.execute(query, tuple(values))
            jobs_list = cursor.fetchall()

            if role == 'job seeker' and jobs_list:
                cursor.execute(
                    """SELECT job_id, job_title, company
                    FROM applications
                    WHERE user_id = %s""",
                    (session['user_id'],),
                )
                user_apps = cursor.fetchall()
                linked_ids = {a['job_id'] for a in user_apps if a['job_id'] is not None}
                legacy_pairs = {
                    (a['job_title'], a['company'])
                    for a in user_apps
                    if a['job_id'] is None
                }
                for j in jobs_list:
                    if j['id'] in linked_ids or (j['job_title'], j['company']) in legacy_pairs:
                        applied_job_ids.add(j['id'])
    except mysql.connector.Error:
        flash('Unable to load jobs right now. Please try again.', 'error')

    return render_template(
        'jobs.html',
        jobs=jobs_list,
        keyword=keyword,
        location=location,
        role=role,
        applied_job_ids=applied_job_ids,
    )


# JOB DETAILS
@app.route('/job_details/<int:job_id>')
def job_details(job_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    role = session.get('role')
    already_applied = False

    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                "SELECT * FROM jobs WHERE id = %s",
                (job_id,),
            )
            job = cursor.fetchone()

            if not job:
                flash('Job not found.', 'error')
                return redirect(url_for('jobs'))

            if role == 'job seeker':
                cursor.execute(
                    """SELECT id FROM applications
                    WHERE user_id = %s
                    AND (
                        job_id = %s
                        OR (job_id IS NULL AND job_title = %s AND company = %s)
                    )
                    LIMIT 1""",
                    (session['user_id'], job_id, job['job_title'], job['company']),
                )
                already_applied = cursor.fetchone() is not None
    except mysql.connector.Error:
        flash('Unable to load job details right now. Please try again.', 'error')
        return redirect(url_for('jobs'))

    return render_template(
        'job_details.html',
        job=job,
        role=role,
        already_applied=already_applied,
    )


# APPLY FOR JOB
@app.route('/apply/<int:job_id>', methods=['POST'])
def apply_job(job_id):
    if 'user_id' not in session or session.get('role') != 'job seeker':
        return redirect(url_for('login'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                "SELECT * FROM jobs WHERE id = %s",
                (job_id,),
            )
            job = cursor.fetchone()

            if not job:
                flash('Job not found.', 'error')
                return redirect(url_for('jobs'))

            cursor.execute(
                """SELECT id FROM applications
                WHERE user_id = %s
                AND (
                    job_id = %s
                    OR (job_id IS NULL AND job_title = %s AND company = %s)
                )
                LIMIT 1""",
                (session['user_id'], job_id, job['job_title'], job['company']),
            )

            if cursor.fetchone():
                flash('You have already applied for this job.', 'error')
                return redirect(url_for('job_details', job_id=job_id))

            cursor.execute(
                """INSERT INTO applications
                (user_id, job_id, job_title, company)
                VALUES (%s, %s, %s, %s)""",
                (session['user_id'], job_id, job['job_title'], job['company']),
            )
            applicant_name = session.get('user_name', 'A candidate')
            _create_notification(
                cursor,
                job['recruiter_id'],
                'application',
                'New Job Application',
                f'{applicant_name} applied for "{job["job_title"]}" at {job["company"]}.',
                '/view_applicants',
            )
            _notify_active_admins(
                cursor,
                'application',
                'New Application Submitted',
                f'{applicant_name} applied for "{job["job_title"]}" at {job["company"]}.',
                '/admin/applications',
            )
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while submitting your application. Please try again.', 'error')
        return redirect(url_for('job_details', job_id=job_id))

    flash('Application submitted successfully!', 'success')
    return redirect(url_for('my_applications'))


# MY APPLICATIONS
@app.route('/my_applications')
def my_applications():
    if 'user_id' not in session or session.get('role') != 'job seeker':
        return redirect(url_for('login'))

    applications = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                """SELECT * FROM applications
                WHERE user_id = %s
                ORDER BY applied_at DESC""",
                (session['user_id'],),
            )
            applications = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load your applications right now. Please try again.', 'error')

    return render_template('my_applications.html', applications=applications)


# VIEW APPLICANTS
@app.route('/view_applicants')
def view_applicants():
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    applicants = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                """SELECT
                applications.id,
                applications.user_id,
                users.name,
                users.email,
                applications.job_id,
                applications.job_title,
                applications.company,
                applications.applied_at,
                applications.status,
                profiles.resume
                FROM applications
                JOIN users
                ON applications.user_id = users.id
                LEFT JOIN profiles
                ON applications.user_id = profiles.user_id
                WHERE EXISTS (
                    SELECT 1 FROM jobs
                    WHERE jobs.recruiter_id = %s
                    AND (
                        applications.job_id = jobs.id
                        OR (
                            applications.job_id IS NULL
                            AND applications.job_title = jobs.job_title
                            AND applications.company = jobs.company
                        )
                    )
                )
                ORDER BY applications.applied_at DESC""",
                (session['user_id'],),
            )
            applicants = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load applicants right now. Please try again.', 'error')

    return render_template('view_applicants.html', applicants=applicants)


# UPDATE APPLICATION STATUS
@app.route('/update_application_status/<int:application_id>', methods=['POST'])
def update_application_status(application_id):
    if 'user_id' not in session or session.get('role') != 'recruiter':
        return redirect(url_for('login'))

    status = request.form.get('status', '').strip()

    if status not in ALLOWED_STATUSES:
        flash('Invalid application status.', 'error')
        return redirect(url_for('view_applicants'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                """SELECT applications.id, applications.user_id,
                          applications.job_title, applications.company,
                          applications.status
                FROM applications
                WHERE applications.id = %s
                AND EXISTS (
                    SELECT 1 FROM jobs
                    WHERE jobs.recruiter_id = %s
                    AND (
                        applications.job_id = jobs.id
                        OR (
                            applications.job_id IS NULL
                            AND applications.job_title = jobs.job_title
                            AND applications.company = jobs.company
                        )
                    )
                )
                LIMIT 1""",
                (application_id, session['user_id']),
            )

            app_row = cursor.fetchone()
            if not app_row:
                flash('Application not found.', 'error')
                return redirect(url_for('view_applicants'))

            cursor.execute(
                """UPDATE applications
                SET status = %s
                WHERE id = %s""",
                (status, application_id),
            )
            if app_row['status'] != status:
                _create_notification(
                    cursor,
                    app_row['user_id'],
                    'status',
                    'Application Status Updated',
                    f'Your application for "{app_row["job_title"]}" at {app_row["company"]} is now {status}.',
                    '/my_applications',
                )
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating application status. Please try again.', 'error')
        return redirect(url_for('view_applicants'))

    flash('Application status updated successfully.', 'success')
    return redirect(url_for('view_applicants'))


# AUTHENTICATED RESUME DOWNLOAD / VIEW
@app.route('/resume/<int:user_id>')
def view_resume(user_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    viewer_id = session.get('user_id')
    viewer_role = session.get('role')

    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            authorized = False
            if viewer_role == 'admin':
                authorized = True
            elif viewer_role == 'job seeker' and viewer_id == user_id:
                authorized = True
            elif viewer_role == 'recruiter':
                cursor.execute(
                    """SELECT 1
                    FROM applications
                    WHERE applications.user_id = %s
                    AND EXISTS (
                        SELECT 1 FROM jobs
                        WHERE jobs.recruiter_id = %s
                        AND (
                            applications.job_id = jobs.id
                            OR (
                                applications.job_id IS NULL
                                AND applications.job_title = jobs.job_title
                                AND applications.company = jobs.company
                            )
                        )
                    )
                    LIMIT 1""",
                    (user_id, viewer_id),
                )
                authorized = cursor.fetchone() is not None

            if not authorized:
                abort(403)

            cursor.execute(
                "SELECT resume FROM profiles WHERE user_id = %s",
                (user_id,),
            )
            row = cursor.fetchone()
    except mysql.connector.Error:
        flash('Unable to retrieve resume right now. Please try again.', 'error')
        return redirect(url_for(_dashboard_endpoint_for_role(viewer_role)))

    if not row or not row.get('resume'):
        abort(404)

    file_path = _safe_resolve_resume(row['resume'])
    if not file_path:
        abort(404)

    return send_file(
        file_path,
        mimetype='application/pdf',
        as_attachment=False,
        download_name='resume.pdf',
    )


# JOB SEEKER PROFILE
@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session or session.get('role') != 'job seeker':
        return redirect(url_for('login'))

    if request.method == 'POST':
        phone = request.form.get('phone', '').strip()
        education = request.form.get('education', '').strip()
        skills = request.form.get('skills', '').strip()

        errors = []
        if not phone:
            errors.append('Phone number is required.')
        elif len(phone) > 15 or not PHONE_PATTERN.match(phone):
            errors.append('Please enter a valid phone number (7 to 15 characters).')

        if not education:
            errors.append('Education is required.')
        elif len(education) > 100:
            errors.append('Education must be 100 characters or fewer.')

        if not skills:
            errors.append('Skills are required.')

        resume = request.files.get('resume')
        has_new_resume = bool(resume and resume.filename)
        if has_new_resume and not _is_valid_pdf(resume):
            errors.append('Please upload a valid PDF file only (up to 5 MB).')

        if errors:
            for err in errors:
                flash(err, 'error')
            existing_resume = None
            try:
                with get_db_cursor(dictionary=True) as (_connection, cursor):
                    cursor.execute(
                        "SELECT resume FROM profiles WHERE user_id = %s",
                        (session['user_id'],),
                    )
                    row = cursor.fetchone()
                    existing_resume = row['resume'] if row else None
            except mysql.connector.Error:
                pass
            return render_template(
                'profile.html',
                profile={
                    'phone': phone,
                    'education': education,
                    'skills': skills,
                    'resume': existing_resume,
                },
            ), 400

        try:
            with get_db_cursor(dictionary=True) as (connection, cursor):
                if has_new_resume:
                    cursor.execute(
                        "SELECT resume FROM profiles WHERE user_id = %s",
                        (session['user_id'],),
                    )
                    old_row = cursor.fetchone()
                    old_resume = old_row['resume'] if old_row else None

                    resume_filename = f"user_{session['user_id']}_{uuid.uuid4().hex}.pdf"
                    os.makedirs(PRIVATE_UPLOAD_FOLDER, exist_ok=True)
                    dest_path = os.path.join(PRIVATE_UPLOAD_FOLDER, resume_filename)
                    resume.save(dest_path)

                    try:
                        cursor.execute(
                            """INSERT INTO profiles
                            (user_id, phone, education, skills, resume)
                            VALUES (%s, %s, %s, %s, %s)
                            ON DUPLICATE KEY UPDATE
                            phone = %s,
                            education = %s,
                            skills = %s,
                            resume = %s""",
                            (
                                session['user_id'],
                                phone, education, skills, resume_filename,
                                phone, education, skills, resume_filename,
                            ),
                        )
                        connection.commit()
                    except Exception:
                        if os.path.isfile(dest_path):
                            os.remove(dest_path)
                        raise

                    _remove_replaced_private_resume(old_resume, session['user_id'])
                else:
                    cursor.execute(
                        """INSERT INTO profiles
                        (user_id, phone, education, skills)
                        VALUES (%s, %s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                        phone = %s,
                        education = %s,
                        skills = %s""",
                        (
                            session['user_id'],
                            phone, education, skills,
                            phone, education, skills,
                        ),
                    )
                    connection.commit()
        except mysql.connector.Error:
            flash('A database error occurred while saving your profile. Please try again.', 'error')
            return redirect(url_for('profile'))

        flash('Profile saved successfully!', 'success')
        return redirect(url_for('profile'))

    user_profile = None
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                "SELECT * FROM profiles WHERE user_id = %s",
                (session['user_id'],),
            )
            user_profile = cursor.fetchone()
    except mysql.connector.Error:
        flash('Unable to load your profile right now. Please try again.', 'error')

    return render_template('profile.html', profile=user_profile)


# ==================== ADMIN ROUTES ====================

@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    stats = {
        'total_users': 0,
        'job_seekers': 0,
        'recruiters': 0,
        'admins': 0,
        'active_users': 0,
        'inactive_users': 0,
        'total_jobs': 0,
        'total_applications': 0,
        'legacy_applications': 0,
        'pending': 0,
        'shortlisted': 0,
        'selected': 0,
        'rejected': 0,
    }
    recent_users = []
    recent_jobs = []
    recent_applications = []

    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                """SELECT
                    COUNT(*) AS total_users,
                    SUM(REPLACE(LOWER(TRIM(role)), '_', ' ') = 'job seeker') AS job_seekers,
                    SUM(LOWER(TRIM(role)) = 'recruiter') AS recruiters,
                    SUM(LOWER(TRIM(role)) = 'admin') AS admins,
                    SUM(is_active = 1) AS active_users,
                    SUM(is_active = 0) AS inactive_users
                FROM users"""
            )
            u_row = cursor.fetchone() or {}
            for key in ('total_users', 'job_seekers', 'recruiters', 'admins', 'active_users', 'inactive_users'):
                stats[key] = int(u_row.get(key) or 0)

            cursor.execute("SELECT COUNT(*) AS total_jobs FROM jobs")
            stats['total_jobs'] = int((cursor.fetchone() or {}).get('total_jobs') or 0)

            cursor.execute(
                """SELECT
                    COUNT(*) AS total_applications,
                    SUM(job_id IS NULL) AS legacy_applications,
                    SUM(status = 'Pending') AS pending,
                    SUM(status = 'Shortlisted') AS shortlisted,
                    SUM(status = 'Selected') AS selected,
                    SUM(status = 'Rejected') AS rejected
                FROM applications"""
            )
            a_row = cursor.fetchone() or {}
            for key in ('total_applications', 'legacy_applications', 'pending', 'shortlisted', 'selected', 'rejected'):
                stats[key] = int(a_row.get(key) or 0)

            cursor.execute(
                """SELECT id, name, email, role, is_active, created_at
                FROM users
                ORDER BY created_at DESC, id DESC
                LIMIT 5"""
            )
            recent_users = cursor.fetchall()
            for u in recent_users:
                u['role_normalized'] = _normalize_role(u['role'])

            cursor.execute(
                """SELECT jobs.id, jobs.job_title, jobs.company, jobs.location, jobs.created_at,
                          users.name AS recruiter_name
                FROM jobs
                JOIN users ON jobs.recruiter_id = users.id
                ORDER BY jobs.created_at DESC, jobs.id DESC
                LIMIT 5"""
            )
            recent_jobs = cursor.fetchall()

            cursor.execute(
                """SELECT applications.id, applications.job_id, applications.job_title,
                          applications.company, applications.status, applications.applied_at,
                          users.name AS applicant_name
                FROM applications
                JOIN users ON applications.user_id = users.id
                ORDER BY applications.applied_at DESC, applications.id DESC
                LIMIT 5"""
            )
            recent_applications = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load admin dashboard metrics right now. Please try again.', 'error')

    return render_template(
        'admin_dashboard.html',
        name=session.get('user_name', 'Admin'),
        stats=stats,
        recent_users=recent_users,
        recent_jobs=recent_jobs,
        recent_applications=recent_applications,
    )


@app.route('/admin/users')
@admin_required
def admin_users():
    keyword = request.args.get('keyword', '').strip()
    role_filter = _normalize_role(request.args.get('role', ''))
    status_filter = request.args.get('status', '').strip().lower()

    users_list = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            query = """SELECT
                u.id,
                u.name,
                u.email,
                u.role,
                u.is_active,
                u.created_at,
                (SELECT COUNT(*) FROM jobs j WHERE j.recruiter_id = u.id) AS jobs_count,
                (SELECT COUNT(*) FROM applications a WHERE a.user_id = u.id) AS applications_count,
                (SELECT COUNT(*) FROM profiles p WHERE p.user_id = u.id) AS has_profile
            FROM users u
            WHERE 1=1"""
            params = []

            if keyword:
                query += " AND (u.name LIKE %s OR u.email LIKE %s)"
                like_kw = f'%{keyword}%'
                params.extend([like_kw, like_kw])

            if role_filter in ALLOWED_ROLES:
                query += " AND REPLACE(LOWER(TRIM(u.role)), '_', ' ') = %s"
                params.append(role_filter)

            if status_filter == 'active':
                query += " AND u.is_active = 1"
            elif status_filter == 'inactive':
                query += " AND u.is_active = 0"

            query += " ORDER BY u.created_at DESC, u.id DESC"

            cursor.execute(query, tuple(params))
            users_list = cursor.fetchall()
            for u in users_list:
                u['role_normalized'] = _normalize_role(u['role'])
    except mysql.connector.Error:
        flash('Unable to load users right now. Please try again.', 'error')

    return render_template(
        'admin_users.html',
        users=users_list,
        keyword=keyword,
        role_filter=role_filter,
        status_filter=status_filter,
        current_admin_id=session['user_id'],
    )


@app.route('/admin/users/<int:user_id>/toggle_status', methods=['POST'])
@admin_required
def admin_toggle_user_status(user_id):
    if user_id == session['user_id']:
        flash('You cannot deactivate your own admin account.', 'error')
        return redirect(url_for('admin_users'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                "SELECT id, name, role, is_active FROM users WHERE id = %s LIMIT 1",
                (user_id,),
            )
            target = cursor.fetchone()
            if not target:
                flash('User not found.', 'error')
                return redirect(url_for('admin_users'))

            target_role = _normalize_role(target['role'])
            currently_active = bool(target['is_active'])

            if currently_active and target_role == 'admin' and _count_active_admins(cursor) <= 1:
                flash('Cannot deactivate the last active admin account.', 'error')
                return redirect(url_for('admin_users'))

            new_status = 0 if currently_active else 1
            cursor.execute(
                "UPDATE users SET is_active = %s WHERE id = %s",
                (new_status, user_id),
            )
            action_label = 'deactivated' if not new_status else 'reactivated'
            _notify_active_admins(
                cursor,
                'admin',
                'User Account Status Changed',
                f'{target["name"]} ({target_role.title()}) was {action_label} by {session.get("user_name", "Admin")}.',
                '/admin/users',
            )
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating user status.', 'error')
        return redirect(url_for('admin_users'))

    flash('User deactivated successfully.' if not new_status else 'User reactivated successfully.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:user_id>/role', methods=['POST'])
@admin_required
def admin_update_user_role(user_id):
    new_role_norm = _normalize_role(request.form.get('role', ''))
    if new_role_norm not in ALLOWED_ROLES:
        flash('Invalid role selected.', 'error')
        return redirect(url_for('admin_users'))

    if user_id == session['user_id'] and new_role_norm != 'admin':
        flash('You cannot remove admin privileges from your own account.', 'error')
        return redirect(url_for('admin_users'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                "SELECT id, name, role, is_active FROM users WHERE id = %s LIMIT 1",
                (user_id,),
            )
            target = cursor.fetchone()
            if not target:
                flash('User not found.', 'error')
                return redirect(url_for('admin_users'))

            current_role_norm = _normalize_role(target['role'])
            if (
                current_role_norm == 'admin'
                and target['is_active']
                and new_role_norm != 'admin'
                and _count_active_admins(cursor) <= 1
            ):
                flash('Cannot demote the last active admin account.', 'error')
                return redirect(url_for('admin_users'))

            cursor.execute(
                "UPDATE users SET role = %s WHERE id = %s",
                (DB_ROLE_MAP[new_role_norm], user_id),
            )
            if current_role_norm != new_role_norm:
                _notify_active_admins(
                    cursor,
                    'admin',
                    'User Role Changed',
                    f'{target["name"]} role changed from {current_role_norm.title()} to {new_role_norm.title()}.',
                    '/admin/users',
                )
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating the user role.', 'error')
        return redirect(url_for('admin_users'))

    flash('User role updated successfully.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@admin_required
def admin_delete_user(user_id):
    if user_id == session['user_id']:
        flash('You cannot delete your own admin account.', 'error')
        return redirect(url_for('admin_users'))

    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                """SELECT
                    u.id, u.name, u.role, u.is_active,
                    (SELECT COUNT(*) FROM jobs j WHERE j.recruiter_id = u.id) AS jobs_count,
                    (SELECT COUNT(*) FROM applications a WHERE a.user_id = u.id) AS applications_count,
                    (SELECT COUNT(*) FROM profiles p WHERE p.user_id = u.id) AS profiles_count
                FROM users u
                WHERE u.id = %s
                LIMIT 1""",
                (user_id,),
            )
            target = cursor.fetchone()
            if not target:
                flash('User not found.', 'error')
                return redirect(url_for('admin_users'))

            target_role = _normalize_role(target['role'])
            if target_role == 'admin' and target['is_active'] and _count_active_admins(cursor) <= 1:
                flash('Cannot delete the last active admin account.', 'error')
                return redirect(url_for('admin_users'))

            if target['jobs_count'] or target['applications_count'] or target['profiles_count']:
                flash(
                    'This user has existing jobs, applications, or a profile. '
                    'Deactivate the account instead to preserve historical records.',
                    'error',
                )
                return redirect(url_for('admin_users'))

            cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))
            _notify_active_admins(
                cursor,
                'admin',
                'User Account Deleted',
                f'{target["name"]} ({target_role.title()}) was deleted by {session.get("user_name", "Admin")}.',
                '/admin/users',
            )
            connection.commit()
    except mysql.connector.IntegrityError:
        flash('Cannot delete this user because related records exist. Deactivate instead.', 'error')
        return redirect(url_for('admin_users'))
    except mysql.connector.Error:
        flash('A database error occurred while deleting the user.', 'error')
        return redirect(url_for('admin_users'))

    flash('User deleted successfully.', 'success')
    return redirect(url_for('admin_users'))


@app.route('/admin/jobs')
@admin_required
def admin_jobs():
    keyword = request.args.get('keyword', '').strip()
    location = request.args.get('location', '').strip()

    jobs_list = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            query = """SELECT
                j.*,
                u.name AS recruiter_name,
                u.email AS recruiter_email,
                (SELECT COUNT(*) FROM applications a WHERE a.job_id = j.id) AS applications_count
            FROM jobs j
            JOIN users u ON j.recruiter_id = u.id
            WHERE 1=1"""
            params = []

            if keyword:
                query += " AND (j.job_title LIKE %s OR j.company LIKE %s OR u.name LIKE %s)"
                like_kw = f'%{keyword}%'
                params.extend([like_kw, like_kw, like_kw])

            if location:
                query += " AND j.location LIKE %s"
                params.append(f'%{location}%')

            query += " ORDER BY j.created_at DESC, j.id DESC"

            cursor.execute(query, tuple(params))
            jobs_list = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load job postings right now. Please try again.', 'error')

    return render_template(
        'admin_jobs.html',
        jobs=jobs_list,
        keyword=keyword,
        location=location,
    )


@app.route('/admin/jobs/<int:job_id>/delete', methods=['POST'])
@admin_required
def admin_delete_job(job_id):
    deleted = 0
    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                "SELECT id, job_title, company FROM jobs WHERE id = %s LIMIT 1",
                (job_id,),
            )
            job_row = cursor.fetchone()
            if job_row:
                cursor.execute("DELETE FROM jobs WHERE id = %s", (job_id,))
                deleted = cursor.rowcount
                if deleted:
                    _notify_active_admins(
                        cursor,
                        'admin',
                        'Job Posting Removed',
                        f'{session.get("user_name", "Admin")} deleted "{job_row["job_title"]}" at {job_row["company"]}.',
                        '/admin/jobs',
                    )
                connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while deleting the job posting.', 'error')
        return redirect(url_for('admin_jobs'))

    if deleted:
        flash('Job posting deleted. Any linked application records have been preserved.', 'success')
    else:
        flash('Job posting not found or already deleted.', 'error')

    return redirect(url_for('admin_jobs'))


@app.route('/admin/applications')
@admin_required
def admin_applications():
    keyword = request.args.get('keyword', '').strip()
    status_filter = request.args.get('status', '').strip()

    applications_list = []
    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            query = """SELECT
                a.id,
                a.user_id,
                a.job_id,
                a.job_title,
                a.company,
                a.applied_at,
                a.status,
                u.name AS applicant_name,
                u.email AS applicant_email,
                p.resume,
                r.name AS recruiter_name
            FROM applications a
            JOIN users u ON a.user_id = u.id
            LEFT JOIN profiles p ON a.user_id = p.user_id
            LEFT JOIN jobs j ON a.job_id = j.id
            LEFT JOIN users r ON j.recruiter_id = r.id
            WHERE 1=1"""
            params = []

            if keyword:
                query += " AND (a.job_title LIKE %s OR a.company LIKE %s OR u.name LIKE %s OR u.email LIKE %s)"
                like_kw = f'%{keyword}%'
                params.extend([like_kw, like_kw, like_kw, like_kw])

            if status_filter in ALLOWED_STATUSES:
                query += " AND a.status = %s"
                params.append(status_filter)

            query += " ORDER BY a.applied_at DESC, a.id DESC"

            cursor.execute(query, tuple(params))
            applications_list = cursor.fetchall()
    except mysql.connector.Error:
        flash('Unable to load applications right now. Please try again.', 'error')

    return render_template(
        'admin_applications.html',
        applications=applications_list,
        keyword=keyword,
        status_filter=status_filter,
        allowed_statuses=ALLOWED_STATUSES,
    )


@app.route('/admin/applications/<int:application_id>/status', methods=['POST'])
@admin_required
def admin_update_application_status(application_id):
    status = request.form.get('status', '').strip()
    if status not in ALLOWED_STATUSES:
        flash('Invalid application status.', 'error')
        return redirect(url_for('admin_applications'))

    updated = False
    try:
        with get_db_cursor(dictionary=True) as (connection, cursor):
            cursor.execute(
                """SELECT id, user_id, job_title, company, status
                FROM applications
                WHERE id = %s
                LIMIT 1""",
                (application_id,),
            )
            app_row = cursor.fetchone()
            if app_row:
                updated = True
                cursor.execute(
                    "UPDATE applications SET status = %s WHERE id = %s",
                    (status, application_id),
                )
                if app_row['status'] != status:
                    _create_notification(
                        cursor,
                        app_row['user_id'],
                        'status',
                        'Application Status Updated',
                        f'Your application for "{app_row["job_title"]}" at {app_row["company"]} is now {status}.',
                        '/my_applications',
                    )
                connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating application status.', 'error')
        return redirect(url_for('admin_applications'))

    if updated:
        flash('Application status updated successfully.', 'success')
    else:
        flash('Application not found.', 'error')

    return redirect(url_for('admin_applications'))


# ==================== NOTIFICATIONS ROUTES ====================

@app.route('/notifications')
def notifications():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    status_filter = request.args.get('filter', 'all').strip().lower()
    if status_filter not in ('all', 'unread', 'read'):
        status_filter = 'all'

    items = []
    counts = {'all': 0, 'unread': 0, 'read': 0}

    try:
        with get_db_cursor(dictionary=True) as (_connection, cursor):
            cursor.execute(
                """SELECT
                    COUNT(*) AS total,
                    SUM(is_read = 0) AS unread,
                    SUM(is_read = 1) AS read_count
                FROM notifications
                WHERE user_id = %s""",
                (session['user_id'],),
            )
            c_row = cursor.fetchone() or {}
            counts['all'] = int(c_row.get('total') or 0)
            counts['unread'] = int(c_row.get('unread') or 0)
            counts['read'] = int(c_row.get('read_count') or 0)

            query = """SELECT id, category, title, message, link, is_read, created_at
                FROM notifications
                WHERE user_id = %s"""
            params = [session['user_id']]
            if status_filter == 'unread':
                query += " AND is_read = 0"
            elif status_filter == 'read':
                query += " AND is_read = 1"
            query += " ORDER BY created_at DESC, id DESC"

            cursor.execute(query, tuple(params))
            items = cursor.fetchall()
            for item in items:
                item['safe_link'] = _sanitize_notification_link(item.get('link'))
    except mysql.connector.Error:
        flash('Unable to load notifications right now. Please try again.', 'error')

    return render_template(
        'notifications.html',
        notifications=items,
        status_filter=status_filter,
        counts=counts,
        dashboard_endpoint=_dashboard_endpoint_for_role(session.get('role')),
    )


@app.route('/notifications/<int:notification_id>/read', methods=['POST'])
def mark_notification_read(notification_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    next_filter = request.form.get('filter', 'all').strip().lower()
    if next_filter not in ('all', 'unread', 'read'):
        next_filter = 'all'

    try:
        with get_db_cursor() as (connection, cursor):
            cursor.execute(
                """UPDATE notifications
                SET is_read = 1
                WHERE id = %s AND user_id = %s""",
                (notification_id, session['user_id']),
            )
            updated = cursor.rowcount
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating the notification.', 'error')
        return redirect(url_for('notifications', filter=next_filter))

    if not updated:
        flash('Notification not found.', 'error')
    return redirect(url_for('notifications', filter=next_filter))


@app.route('/notifications/<int:notification_id>/unread', methods=['POST'])
def mark_notification_unread(notification_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    next_filter = request.form.get('filter', 'all').strip().lower()
    if next_filter not in ('all', 'unread', 'read'):
        next_filter = 'all'

    try:
        with get_db_cursor() as (connection, cursor):
            cursor.execute(
                """UPDATE notifications
                SET is_read = 0
                WHERE id = %s AND user_id = %s""",
                (notification_id, session['user_id']),
            )
            updated = cursor.rowcount
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating the notification.', 'error')
        return redirect(url_for('notifications', filter=next_filter))

    if not updated:
        flash('Notification not found.', 'error')
    return redirect(url_for('notifications', filter=next_filter))


@app.route('/notifications/mark_all_read', methods=['POST'])
def mark_all_notifications_read():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    next_filter = request.form.get('filter', 'all').strip().lower()
    if next_filter not in ('all', 'unread', 'read'):
        next_filter = 'all'

    try:
        with get_db_cursor() as (connection, cursor):
            cursor.execute(
                """UPDATE notifications
                SET is_read = 1
                WHERE user_id = %s AND is_read = 0""",
                (session['user_id'],),
            )
            updated = cursor.rowcount
            connection.commit()
    except mysql.connector.Error:
        flash('A database error occurred while updating notifications.', 'error')
        return redirect(url_for('notifications', filter=next_filter))

    if updated:
        flash('All notifications marked as read.', 'success')
    else:
        flash('No unread notifications to mark as read.', 'success')
    return redirect(url_for('notifications', filter=next_filter))


# LOGOUT
@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('home'))


# RUN APPLICATION
if __name__ == '__main__':
    app.run(debug=_env_bool('FLASK_DEBUG', False))
