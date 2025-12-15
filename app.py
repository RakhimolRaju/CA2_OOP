from flask import (
    Flask, render_template, redirect,
    url_for, request, flash, send_from_directory
)
from datetime import datetime 
from flask import jsonify
from flask_mail import Mail, Message
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user,
    login_required, logout_user, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from sqlalchemy import func
from flask import abort
import os

# -------------------- APP CONFIG --------------------

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this-secret-key'   # change for real deployment
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///insider.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# ---------- OUTLOOK SMTP EMAIL CONFIG ---------- #
app.config['MAIL_SERVER'] = 'smtp.office365.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = '20029508@mydbs.ie'   
app.config['MAIL_PASSWORD'] = 'nX2NA.lG'
app.config['MAIL_DEFAULT_SENDER'] = app.config['MAIL_USERNAME']

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

mail = Mail(app)  # <-- NEW: initialize Flask-Mail



# -------------------- MODELS --------------------


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')  # 'user' or 'admin'
    department = db.Column(db.String(80))


class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    action_type = db.Column(db.String(50))   # login, failed_login, file_download, etc.
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)
    risk_score = db.Column(db.Integer, default=0)


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    activity_id = db.Column(db.Integer, db.ForeignKey('activity_log.id'))
    risk_level = db.Column(db.String(20))   # Low, Medium, High
    description = db.Column(db.Text)
    status = db.Column(db.String(20), default='Open')  # Open / Resolved


class UserProfile(db.Model):
    __tablename__ = 'user_profile'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)

    avg_downloads_per_day = db.Column(db.Float, default=0.0)
    std_downloads_per_day = db.Column(db.Float, default=0.0)

    avg_login_hour = db.Column(db.Float, default=9.0)   # e.g. 9 AM typical login
    std_login_hour = db.Column(db.Float, default=3.0)   # variation in hours

    last_profile_update = db.Column(db.DateTime)

    user = db.relationship(
        'User',
        backref=db.backref('profile', uselist=False),
        lazy=True
    )



@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))
#--------------------------------------------------------------

def send_email_alert(subject, body, to_email=None):
    """
    Helper to send a simple text email using Outlook SMTP.
    """
    if to_email is None:
        to_email = app.config['MAIL_USERNAME']  # default: send to yourself/admin

    try:
        msg = Message(subject, recipients=[to_email])
        msg.body = body
        mail.send(msg)
        print("Email alert sent to", to_email)
    except Exception as e:
        print("Error sending email alert:", e)



# -------------------- RISK & ANOMALY LOGIC --------------------


def calculate_risk(action_type, timestamp):
    """
    Simple rule-based risk scoring.
    """
    score = 0

    # Base rules by action type
    if action_type == 'failed_login':
        score += 40
    elif action_type == 'file_download':
        score += 20
    elif action_type == 'restricted_access':
        score += 60
    elif action_type == 'unauthorized_action':
        score += 80
    elif action_type == 'login':
        score += 5

    # Time-based rule: late night activity → more risk
    hour = timestamp.hour
    if hour < 6 or hour > 22:  # 10PM–6AM
        score += 30

    return min(score, 100)


def create_alert_if_needed(user_id, activity: ActivityLog):
    """
    Immediate alert based only on risk_score.
    """
    rs = activity.risk_score or 0
    if rs >= 70:
        risk_level = 'High'
    elif rs >= 40:
        risk_level = 'Medium'
    else:
        risk_level = 'Low'

    # Save only Medium/High alerts
    if risk_level in ['Medium', 'High']:
        existing = Alert.query.filter_by(activity_id=activity.id).first()
        if existing:
            return

        alert = Alert(
            user_id=user_id,
            activity_id=activity.id,
            risk_level=risk_level,
            description=f"Suspicious {activity.action_type} at {activity.timestamp}",
        )
        db.session.add(alert)
        db.session.commit()

        # ---------- EMAIL NOTIFICATION FOR HIGH RISK ALERTS ---------- #
        if risk_level == 'High':
            email_body = f"""High risk alert generated in InsiderGuard

User ID: {user_id}
Activity ID: {activity.id}
Action type: {activity.action_type}
Risk score: {activity.risk_score}
Time (UTC): {activity.timestamp}

Details:
{activity.details or '(no additional details)'}
"""

            # send to yourself/admin; change to another email if you want
            send_email_alert(
                subject="🚨 HIGH RISK ALERT - InsiderGuard",
                body=email_body,
                to_email="20029508@mydbs.ie"   
            )
            # ⭐ AUTO-RESOLVE ALERT AFTER EMAIL
            alert.status = "Resolved"
            db.session.commit()



def count_user_events(user_id, action_type=None, minutes=60):
    since = datetime.utcnow() - timedelta(minutes=minutes)
    q = ActivityLog.query.filter(ActivityLog.timestamp >= since)
    if user_id is not None:
        q = q.filter(ActivityLog.user_id == user_id)
    if action_type:
        q = q.filter(ActivityLog.action_type == action_type)
    return q.count()


def z_score(value, mean, std):
    if std is None or std == 0:
        return 0.0
    return (value - mean) / std


def get_user_profile(user_id):
    profile = UserProfile.query.filter_by(user_id=user_id).first()
    if profile:
        return profile

    # Fallback: compute simple baseline from logs (non-persistent object)
    total_downloads = ActivityLog.query.filter_by(
        user_id=user_id, action_type='file_download'
    ).count()
    first_log = ActivityLog.query.filter_by(
        user_id=user_id
    ).order_by(ActivityLog.timestamp.asc()).first()
    days = 1
    if first_log:
        days = max(1, (datetime.utcnow() - first_log.timestamp).days)
    avg = total_downloads / days
    class P:
        pass
    p = P()
    p.avg_downloads_per_day = avg
    p.std_downloads_per_day = 0.0
    p.avg_login_hour = 9.0
    p.std_login_hour = 3.0
    return p


def behavioral_anomaly_check(log: ActivityLog):
    """
    Called after a new ActivityLog is created & committed.
    Creates Medium/High alerts for anomalous behavior.
    """
    if log.user_id is None:
        return 0, []

    user_id = log.user_id
    action = log.action_type
    ts = log.timestamp

    risk_increase = 0
    reasons = []

    # 1) Failed-login flood (10 minutes)
    failed_count_10m = count_user_events(
        user_id, action_type='failed_login', minutes=10
    )
    if failed_count_10m >= 5:
        risk_increase += 40
        reasons.append(f"{failed_count_10m} failed logins in 10 minutes")

    # 2) Download burst (last 60 minutes)
    downloads_60m = count_user_events(
        user_id, action_type='file_download', minutes=60
    )
    if downloads_60m >= 10:
        risk_increase += 40
        reasons.append(f"{downloads_60m} downloads in last hour")

    # 3) Baseline check for downloads today
    profile = get_user_profile(user_id)
    if action == 'file_download':
        start_today = datetime.utcnow().replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        downloads_today = ActivityLog.query.filter(
            ActivityLog.user_id == user_id,
            ActivityLog.action_type == 'file_download',
            ActivityLog.timestamp >= start_today
        ).count()
        mean = getattr(profile, 'avg_downloads_per_day', 0.0)
        std = getattr(profile, 'std_downloads_per_day', 0.0) or 0.0
        if std > 0:
            z = z_score(downloads_today, mean, std)
            if z >= 2:
                risk_increase += 30
                reasons.append(f"Downloads today z={z:.1f} vs baseline")
        else:
            if downloads_today >= max(6, mean * 3):
                risk_increase += 20
                reasons.append("Unusually many downloads (fallback check)")

    # 4) Time anomaly for logins
    if action == 'login':
        prof_hour = getattr(profile, 'avg_login_hour', None)
        prof_std = getattr(profile, 'std_login_hour', None) or 0.0
        hour = ts.hour
        if prof_hour is not None:
            if prof_std > 0:
                z = z_score(hour, prof_hour, prof_std)
                if abs(z) >= 2:
                    risk_increase += 30
                    reasons.append(f"Login hour z={z:.1f} outside usual hours")
            else:
                if abs(hour - prof_hour) >= 6:
                    risk_increase += 20
                    reasons.append("Login at unusual hour (fallback)")

    # 5) Novelty: first time performing this action (except login/fail)
    if action not in ('login', 'failed_login'):
        prev_same = ActivityLog.query.filter(
            ActivityLog.user_id == user_id,
            ActivityLog.action_type == action,
            ActivityLog.id != log.id
        ).count()
        if prev_same == 0:
            risk_increase += 15
            reasons.append("First time performing this action")

    # 6) Sequence: failed login shortly before download
    if action == 'file_download':
        since = ts - timedelta(minutes=5)
        recent_failed = ActivityLog.query.filter(
            ActivityLog.user_id == user_id,
            ActivityLog.action_type == 'failed_login',
            ActivityLog.timestamp >= since
        ).count()
        if recent_failed > 0:
            risk_increase += 30
            reasons.append(f"{recent_failed} failed login(s) shortly before download")

    # If any risk increase, translate to risk level and create alert if moderate/high
    if risk_increase > 0:
        total_score = (log.risk_score or 0) + risk_increase
        if total_score >= 80:
            level = 'High'
        elif total_score >= 50:
            level = 'Medium'
        else:
            level = 'Low'

        if level in ('Medium', 'High'):
            existing = Alert.query.filter_by(activity_id=log.id).first()
            if not existing:
                description = f"Behavioral anomaly: {'; '.join(reasons)}"
                alert = Alert(
                    user_id=user_id,
                    activity_id=log.id,
                    risk_level=level,
                    description=description
                )
                db.session.add(alert)
                db.session.commit()

    return risk_increase, reasons


# -------------------- ROUTES: CORE NAVIGATION --------------------


@app.route('/')
@login_required
def index():
    # If admin → go to admin dashboard
    if current_user.role == "admin":
        return redirect(url_for("admin_dashboard"))

    # ===== USER WEEKLY ACTIVITY DATA FOR CHART =====
    from datetime import datetime, timedelta

    labels = []
    counts = []

    for i in range(7):
        day = datetime.utcnow() - timedelta(days=i)
        day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day.replace(hour=23, minute=59, second=59, microsecond=999999)

        count = ActivityLog.query.filter(
            ActivityLog.user_id == current_user.id,
            ActivityLog.timestamp >= day_start,
            ActivityLog.timestamp <= day_end
        ).count()

        labels.append(day.strftime("%a"))   # Example: Mon, Tue, Wed
        counts.append(count)

    labels.reverse()
    counts.reverse()

    weekly_data = {"labels": labels, "counts": counts}

    # Pass weekly_data → dashboard.html
    return render_template("dashboard.html", weekly_data=weekly_data)



# -------------------- AUTH: LOGIN / LOGOUT / REGISTER --------------------


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            login_user(user)

            # Log successful login
            ts = datetime.utcnow()
            score = calculate_risk('login', ts)
            log = ActivityLog(
                user_id=user.id,
                action_type='login',
                timestamp=ts,
                details='User login',
                risk_score=score
            )
            db.session.add(log)
            db.session.commit()
            create_alert_if_needed(user.id, log)
            behavioral_anomaly_check(log)

            return redirect(url_for('index'))
        else:
            flash('Invalid credentials', 'danger')

            # Log failed login (user_id may be None)
            ts = datetime.utcnow()
            score = calculate_risk('failed_login', ts)
            log = ActivityLog(
                user_id=user.id if user else None,
                action_type='failed_login',
                timestamp=ts,
                details=f'Failed login attempt for {username}',
                risk_score=score
            )
            db.session.add(log)
            db.session.commit()
            # We can treat repeated failed logins as suspicious via behavioural_anomaly_check
            behavioral_anomaly_check(log)

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        department = request.form.get('department', '').strip()

        if not username or not password:
            flash('Username and password are required.', 'danger')
            return redirect(url_for('register'))

        existing = User.query.filter_by(username=username).first()
        if existing:
            flash('Username already taken. Choose another.', 'warning')
            return redirect(url_for('register'))

        user = User(
            username=username,
            password_hash=generate_password_hash(password),
            role='user',
            department=department or None
        )
        db.session.add(user)
        db.session.commit()
        # After creating the user and committing to get new_user.id
        new_profile = UserProfile(
            user_id=user.id,
            avg_downloads_per_day=0.0,
            std_downloads_per_day=0.0,
            avg_login_hour=9.0,
            std_login_hour=3.0,
            last_profile_update=datetime.utcnow()
        )

        db.session.add(new_profile)
        db.session.commit()

        flash('Registration successful. You can now log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')



@app.route('/my_profile')
@login_required
def my_profile():
    profile = None
    if current_user.profile:
        profile = current_user.profile  # UserProfile data (behaviour stats)

    return render_template('my_profile.html', user=current_user, profile=profile)




@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        current_pw = request.form['current_password']
        new_pw = request.form['new_password']
        confirm_pw = request.form['confirm_password']

        if not check_password_hash(current_user.password_hash, current_pw):
            flash('Current password is incorrect.', 'danger')
            return redirect(url_for('change_password'))

        if not new_pw or new_pw != confirm_pw:
            flash('New passwords do not match or are empty.', 'warning')
            return redirect(url_for('change_password'))

        current_user.password_hash = generate_password_hash(new_pw)
        db.session.commit()
        flash('Password changed successfully.', 'success')
        return redirect(url_for('index'))

    return render_template('change_password.html')






@app.route('/admin/users/<int:user_id>/profile')
@login_required
def admin_user_profile(user_id):
    # Only admins can view other users' profiles
    if current_user.role != 'admin':
        abort(403)

    user = User.query.get_or_404(user_id)
    profile = getattr(user, 'profile', None)

    return render_template(
        'admin_user_profile.html',
        user=user,
        profile=profile
    )

# -------------------- ADMIN PAGES --------------------

@app.route('/admin/dashboard')
@login_required
def admin_dashboard():
    if current_user.role != 'admin':
        return "Unauthorized", 403

    # Summary numbers
    alerts = Alert.query.order_by(Alert.id.desc()).limit(20).all()
    logs_count = ActivityLog.query.count()
    high_risk_count = Alert.query.filter_by(risk_level='High').count()

    # ⭐ NEW: users for dropdown
    users = User.query.order_by(User.username.asc()).all()

    # ---------- BUILD WEEKLY ACTIVITY DATA ----------
    labels = []
    counts = []
    for i in range(7):
        day = datetime.utcnow() - timedelta(days=i)
        start = day.replace(hour=0, minute=0, second=0, microsecond=0)
        end = day.replace(hour=23, minute=59, second=59, microsecond=999999)

        cnt = ActivityLog.query.filter(
            ActivityLog.timestamp >= start,
            ActivityLog.timestamp <= end
        ).count()

        labels.append(day.strftime("%a"))
        counts.append(cnt)

    labels.reverse()
    counts.reverse()

    admin_weekly_data = {"labels": labels, "counts": counts}

    return render_template(
        'admin_dashboard.html',
        alerts=alerts,
        logs_count=logs_count,
        high_risk_count=high_risk_count,
        admin_weekly_data=admin_weekly_data,
        users=users              # pass users into template
    )

#-------------------------------------------------------------
@app.route("/admin/user_logs/<int:user_id>")
@login_required
def user_logs(user_id):
    if current_user.role != "admin":
        return "Unauthorized", 403

    logs = (
        ActivityLog.query
        .filter_by(user_id=user_id)
        .order_by(ActivityLog.timestamp.desc())
        .all()
    )

    return jsonify({
        "logs": [
            {
                "id": log.id,
                "action_type": log.action_type,
                "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "risk_score": log.risk_score,
                "details": log.details
            }
            for log in logs
        ]
    })
#-------------------------------------------------------------

#-------------------------------------------------------------


@app.route('/admin/logs')
@login_required
def view_logs():
    if current_user.role != 'admin':
        return "Unauthorized", 403

    logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(100).all()
    return render_template('activity_logs.html', logs=logs)


    


@app.route('/admin/users')
@login_required
def manage_users():
    if current_user.role != 'admin':
        return "Unauthorized", 403

    users = User.query.order_by(User.username.asc()).all()
    return render_template('manage_users.html', users=users)


@app.route('/admin/users/make_admin/<int:user_id>')
@login_required
def make_admin(user_id):
    if current_user.role != 'admin':
        return "Unauthorized", 403

    user = User.query.get_or_404(user_id)
    user.role = 'admin'
    db.session.commit()
    flash(f'{user.username} is now an admin.', 'success')
    return redirect(url_for('manage_users'))


@app.route('/admin/users/reset_password/<int:user_id>', methods=['POST'])
@login_required
def admin_reset_password(user_id):
    if current_user.role != 'admin':
        return "Unauthorized", 403

    new_password = request.form.get('new_password', '').strip()
    if not new_password:
        flash('New password is required.', 'danger')
        return redirect(url_for('manage_users'))

    user = User.query.get_or_404(user_id)
    user.password_hash = generate_password_hash(new_password)
    db.session.commit()
    flash(f'Password for {user.username} has been reset.', 'success')
    return redirect(url_for('manage_users'))


@app.route('/admin/users/delete/<int:user_id>')
@login_required
def delete_user(user_id):
    if current_user.role != 'admin':
        return "Unauthorized", 403

    if current_user.id == user_id:
        flash('You cannot delete yourself.', 'danger')
        return redirect(url_for('manage_users'))

    user = User.query.get_or_404(user_id)
    db.session.delete(user)
    db.session.commit()
    flash('User deleted.', 'info')
    return redirect(url_for('manage_users'))

@app.route('/admin/alerts/high')
@login_required
def view_high_risk_alerts():
    if current_user.role != 'admin':
        return "Unauthorized", 403

    # Join Alert with ActivityLog so we can get the timestamp
    results = (
        db.session.query(Alert, ActivityLog)
        .join(ActivityLog, Alert.activity_id == ActivityLog.id)
        .filter(Alert.risk_level == 'High')
        .order_by(Alert.id.desc())
        .all()
    )

    # Build a simple list of dicts for the template
    high_alerts = []
    for alert, activity in results:
        high_alerts.append({
            "id": alert.id,
            "user_id": alert.user_id,
            "activity_id": alert.activity_id,
            "description": alert.description,
            "timestamp": activity.timestamp.strftime("%Y-%m-%d %H:%M:%S") if activity and activity.timestamp else "",
            "status": alert.status,
            "risk_level": alert.risk_level,
        })

    return render_template("high_risk_alerts.html", alerts=high_alerts)



# -------------------- USER ACTIONS (SIMULATED + DOWNLOAD) --------------------


@app.route('/download/policy')
@login_required
def download_policy():
    """
    Real file download + logging.
    Place a file 'policy.pdf' in a folder called 'downloads' next to app.py.
    """
    ts = datetime.utcnow()
    action_type = 'file_download'

    score = calculate_risk(action_type, ts)
    log = ActivityLog(
        user_id=current_user.id,
        action_type=action_type,
        timestamp=ts,
        details='User downloaded Policy document',
        risk_score=score
    )
    db.session.add(log)
    db.session.commit()
    create_alert_if_needed(current_user.id, log)
    behavioral_anomaly_check(log)

    downloads_dir = os.path.join(app.root_path, 'downloads')
    return send_from_directory(
        directory=downloads_dir,
        path='policy.pdf',
        as_attachment=True
    )


@app.route('/action/download_file')
@login_required
def download_file_action():
    """
    Simulated 'download file' action (no real file), just for risk/log demo.
    """
    ts = datetime.utcnow()
    score = calculate_risk('file_download', ts)

    log = ActivityLog(
        user_id=current_user.id,
        action_type='file_download',
        timestamp=ts,
        details='User downloaded a file (simulated)',
        risk_score=score
    )
    db.session.add(log)
    db.session.commit()
    create_alert_if_needed(current_user.id, log)
    behavioral_anomaly_check(log)

    flash('File download simulated and activity logged.', 'success')
    return redirect(url_for('index'))

@app.route('/admin/alerts/<int:alert_id>')
@login_required
def alert_detail(alert_id):
    if current_user.role != 'admin':
        return "Unauthorized", 403

    alert = Alert.query.get_or_404(alert_id)
    activity = ActivityLog.query.get(alert.activity_id)
    user = None
    if alert.user_id:
        user = User.query.get(alert.user_id)

    return render_template(
        "alert_detail.html",
        alert=alert,
        activity=activity,
        user=user
    )

@app.route('/admin/alerts/<int:alert_id>/resolve', methods=['POST'])
@login_required
def resolve_alert(alert_id):
    if current_user.role != 'admin':
        abort(403)

    alert = Alert.query.get_or_404(alert_id)
    alert.status = "Resolved"
    # If you have a resolved_at column:
    # alert.resolved_at = datetime.utcnow()

    db.session.commit()
    flash("Alert marked as resolved.", "success")

    # Go back to where admin was
    return redirect(request.referrer or url_for('admin_dashboard'))

    

@app.route('/my_activity')
@login_required
def my_activity():
    logs = ActivityLog.query.filter_by(user_id=current_user.id) \
                            .order_by(ActivityLog.timestamp.desc()) \
                            .all()
    return render_template("my_activity.html", logs=logs)



@app.route('/action/restricted_access')
@login_required
def restricted_access():
    ts = datetime.utcnow()
    score = calculate_risk('restricted_access', ts)

    log = ActivityLog(
        user_id=current_user.id,
        action_type='restricted_access',
        timestamp=ts,
        details='User attempted to access a restricted resource',
        risk_score=score
    )
    db.session.add(log)
    db.session.commit()
    create_alert_if_needed(current_user.id, log)
    behavioral_anomaly_check(log)

    flash('Restricted access attempt recorded.', 'warning')
    return redirect(url_for('index'))


@app.route('/action/unauthorized_action')
@login_required
def unauthorized_action():
    ts = datetime.utcnow()
    score = calculate_risk('unauthorized_action', ts)

    log = ActivityLog(
        user_id=current_user.id,
        action_type='unauthorized_action',
        timestamp=ts,
        details='User performed an unauthorized action',
        risk_score=score
    )
    db.session.add(log)
    db.session.commit()
    create_alert_if_needed(current_user.id, log)
    behavioral_anomaly_check(log)

    flash('Unauthorized action recorded. Admin has been notified.', 'danger')
    return redirect(url_for('index'))

@app.route('/api/alerts/live')
@login_required
def get_live_alerts():
    if current_user.role != "admin":
        return {"error": "Unauthorized"}, 403

    alerts = Alert.query.order_by(Alert.id.desc()).limit(10).all()

    alert_data = []
    for a in alerts:
        # Look up the related activity to get its timestamp
        activity = ActivityLog.query.get(a.activity_id)
        if activity and activity.timestamp:
            ts_str = activity.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        else:
            ts_str = ""

        alert_data.append({
            "id": a.id,
            "user_id": a.user_id,
            "activity_id": a.activity_id,
            "risk_level": a.risk_level,
            "description": a.description,
            "timestamp": ts_str,
            "status": a.status
        })

    return {"alerts": alert_data}
# -------------------- MAIN APP RUN --------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)

