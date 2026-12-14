print("✅ routes.py loaded")

from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, abort
from flask_login import login_user, logout_user, login_required, current_user
from SecurityCentralDashboard.utils.discord_notifier import DiscordNotifier
from functools import wraps
from datetime import datetime, timedelta
from sqlalchemy.sql import func
import logging
import requests
import json
import os

from SecurityCentralDashboard.extensions import db
from SecurityCentralDashboard.models import User, LogEntry, ThreatDetection, AlertRule, DiscordAlert
from SecurityCentralDashboard.forms import LoginForm, SetupForm, UserForm, AlertRuleForm, LogSearchForm

routes = Blueprint('routes', __name__)

def get_webhook_url():
    return os.getenv('DISCORD_WEBHOOK_URL', '')

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin():
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

def send_discord_alert(log_count):
    webhook_url = get_webhook_url()
    payload = {
        "embeds": [{
            "title": "🚨 Log Threshold Triggered",
            "description": f"{log_count} logs detected in the last hour.",
            "color": 16776960,
            "footer": {"text": "SecurityCentral Bot • Auto-alert"},
            "timestamp": datetime.utcnow().isoformat()
        }]
    }
    try:
        response = requests.post(webhook_url, data=json.dumps(payload), headers={"Content-Type": "application/json"})
        if response.status_code not in [200, 204]:
            print(f"Discord alert failed: {response.status_code} - {response.text}")
    except Exception as e:
        print(f"Discord alert error: {str(e)}")

def check_log_threshold():
    log_count = LogEntry.query.filter(
        LogEntry.timestamp >= datetime.utcnow() - timedelta(hours=1)
    ).count()
    if log_count >= 25:
        send_discord_alert(log_count)

@routes.route('/')
def index():
    if not current_user.is_authenticated:
        return redirect(url_for('routes.login'))
    return redirect(url_for('routes.dashboard'))

@routes.route('/dashboard')
@login_required
def dashboard():
    check_log_threshold()

    recent_logs = LogEntry.query.filter(
        LogEntry.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).count()

    recent_threats = ThreatDetection.query.filter(
        ThreatDetection.timestamp >= datetime.utcnow() - timedelta(hours=24)
    ).count()

    active_threats = ThreatDetection.query.filter_by(status='ACTIVE').count()

    threats = ThreatDetection.query.order_by(ThreatDetection.timestamp.desc()).limit(10).all()

    log_types = db.session.query(
        LogEntry.log_type, func.count(LogEntry.id)
    ).group_by(LogEntry.log_type).all()

    severities = db.session.query(
        ThreatDetection.severity, func.count(ThreatDetection.id)
    ).group_by(ThreatDetection.severity).all()

    return render_template(
        'dashboard.html',
        recent_logs=recent_logs,
        recent_threats=recent_threats,
        active_threats=active_threats,
        threats=threats,
        log_types=log_types,
        severities=severities
    )

from SecurityCentralDashboard.utils.discord_notifier import DiscordNotifier

@routes.route('/trigger-log-alert')
@login_required
def trigger_log_alert():
    notifier = DiscordNotifier()
    notifier.send_system_alert(
        title="Log Threshold Triggered",
        message="More than 25 logs detected in the past hour.",
        severity="warning"
    )
    flash("Threshold check triggered. Discord alert dispatched via notifier.", "info")
    return redirect(url_for('routes.dashboard'))

@routes.route('/profile')
@login_required
def profile():
    return render_template('profile.html')

@routes.route('/admin_panel')
@login_required
@admin_required
def admin_panel():
    user_count = User.query.count()
    log_count = LogEntry.query.count()
    threat_count = ThreatDetection.query.count()
    alert_rule_count = AlertRule.query.count()
    return render_template('admin_panel.html',
        user_count=user_count,
        log_count=log_count,
        threat_count=threat_count,
        alert_rule_count=alert_rule_count
    )

@routes.route('/threats')
@login_required
def threats():
    page = request.args.get('page', 1, type=int)
    per_page = 20
    threats = ThreatDetection.query.order_by(
        ThreatDetection.timestamp.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)
    return render_template('alerts.html', threats=threats)

@routes.route('/logs')
@login_required
def logs():
    form = LogSearchForm()
    page = request.args.get('page', 1, type=int)
    per_page = 50

    query = LogEntry.query
    if request.args.get('search_term'):
        query = query.filter(LogEntry.raw_log.contains(request.args.get('search_term')))
    if request.args.get('log_type'):
        query = query.filter(LogEntry.log_type == request.args.get('log_type'))
    if request.args.get('severity'):
        query = query.filter(LogEntry.severity == request.args.get('severity'))

    logs = query.order_by(LogEntry.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template('logs.html', logs=logs, form=form)

@routes.route('/setup', methods=['GET', 'POST'])
def setup():
    if User.query.filter_by(role='admin').first():
        flash('Setup already completed.', 'info')
        return redirect(url_for('routes.login'))

    form = SetupForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data,
            email=form.email.data,
            role='admin'
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        flash('Admin account created successfully! Please log in.', 'success')
        return redirect(url_for('routes.login'))

    return render_template('setup.html', form=form)

@routes.route('/login', methods=['GET', 'POST'])
def login():
    if not User.query.filter_by(role='admin').first():
        return redirect(url_for('routes.setup'))
    if current_user.is_authenticated:
        return redirect(url_for('routes.dashboard'))

    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data) and user.is_active:
            login_user(user)
            user.last_login = datetime.utcnow()
            db.session.commit()
            next_page = request.args.get('next')
            return redirect(next_page) if next_page else redirect(url_for('routes.dashboard'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template('login.html', form=form)

@routes.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.', 'info')
    return redirect(url_for('routes.login'))

@routes.route('/admin/users')
@login_required
@admin_required
def manage_users():
    page = request.args.get('page', 1, type=int)
    users = User.query.paginate(page=page, per_page=20, error_out=False)
    return render_template('users.html', users=users)

@routes.route('/admin/user/new', methods=['GET', 'POST'])
@login_required
@admin_required
def create_user():
    form = UserForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data,
            email=form.email.data,
            role=form.role.data,
            is_active=form.is_active.data
        )
        if form.password.data:
            user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('User created successfully.', 'success')
        return redirect(url_for('routes.manage_users'))

    return render_template('user_form.html', form=form, title='Create User')

@routes.route('/admin/user/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
@admin_required
def edit_user(user_id):
    user = User.query.get_or_404(user_id)
    form = UserForm(obj=user)

    if form.validate_on_submit():
        user.username = form.username.data
        user.email = form.email.data
        user.role = form.role.data
        user.is_active = form.is_active.data
        if form.password.data:
            user.set_password(form.password.data)
        db.session.commit()
        flash('User updated successfully.', 'success')
        return redirect(url_for('routes.manage_users'))

    return render_template('user_form.html', form=form, user=user, title='Edit User')

@routes.route('/admin/user/<int:user_id>/delete', methods=['POST'])
@login_required
@admin_required
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash('You cannot delete your own account.', 'error')
        return redirect(url_for('routes.manage_users'))

    db.session.delete(user)
    db.session.commit()
    flash('User deleted successfully.', 'success')
    return redirect(url_for('routes.manage_users'))

@routes.route('/api/dashboard-data')
@login_required
def dashboard_data():
    hours = []
    log_counts = []
    threat_counts = []

    for i in range(24):
        hour_start = datetime.utcnow() - timedelta(hours=i + 1)
        hour_end = datetime.utcnow() - timedelta(hours=i)

        logs = LogEntry.query.filter(
            LogEntry.timestamp >= hour_start,
            LogEntry.timestamp < hour_end
        ).count()

        threats = ThreatDetection.query.filter(
            ThreatDetection.timestamp >= hour_start,
            ThreatDetection.timestamp < hour_end
        ).count()

        hours.append(hour_start.strftime('%H:%M'))
        log_counts.append(logs)
        threat_counts.append(threats)

    return jsonify({
        'hours': list(reversed(hours)),
        'log_counts': list(reversed(log_counts)),
        'threat_counts': list(reversed(threat_counts))
    })

@routes.route('/admin/simulate-log', methods=['POST'])
@login_required
@admin_required
def simulate_log():
    import random
    log_types = ['apache', 'nginx', 'system']
    severities = ['info', 'warning', 'error', 'critical']

    log = LogEntry(
        log_type=random.choice(log_types),
        severity=random.choice(severities),
        raw_log=f'Simulated log entry @ {datetime.utcnow().isoformat()}',
        source_file='/var/log/simulated.log',
        timestamp=datetime.utcnow()
    )
    db.session.add(log)
    db.session.commit()

    check_log_threshold()

    return jsonify({'status': 'success', 'message': 'Log generated'})

@routes.route('/api/test-webhook', methods=['POST'])
@login_required
@admin_required
def test_webhook():
    try:
        payload = {
            "embeds": [{
                "title": "🔔 Webhook Test",
                "description": "Test alert from SecurityCentral Dashboard.",
                "color": 3066993,
                "footer": {"text": "SecurityCentral Bot • Test"},
                "timestamp": datetime.utcnow().isoformat()
            }]
        }
        response = requests.post(get_webhook_url(), data=json.dumps(payload), headers={"Content-Type": "application/json"})
        if response.status_code in [200, 204]:
            return jsonify({'success': True, 'message': 'Webhook test successful'})
        else:
            return jsonify({'success': False, 'message': f'Webhook failed: {response.status_code}'})
    except Exception as e:
        return jsonify({'success': False, 'message': str(e)})

@routes.route('/api/get-config')
@login_required
@admin_required
def get_config():
    return jsonify({
        'webhook_url': get_webhook_url(),
        'alert_threshold': 25
    })

@routes.route('/api/save-config', methods=['POST'])
@login_required
@admin_required
def save_config():
    data = request.get_json()
    from flask import current_app
    current_app.config['DISCORD_WEBHOOK_URL'] = data.get('webhook_url')
    current_app.config['ALERT_THRESHOLD'] = data.get('alert_threshold', 25)
    return jsonify({'success': True})

@routes.route('/api/export-data')
@login_required
@admin_required
def export_data():
    import csv
    import io
    logs = LogEntry.query.order_by(LogEntry.timestamp.desc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp', 'Log Type', 'Severity', 'Source', 'Raw Log'])
    for log in logs:
        writer.writerow([
            log.id,
            log.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            log.log_type,
            log.severity,
            log.source_file or 'N/A',
            log.raw_log
        ])
    output.seek(0)
    from flask import Response
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=log_export_{datetime.utcnow().strftime("%Y%m%d")}.csv'}
    )

@routes.route('/api/clean-logs', methods=['POST'])
@login_required
@admin_required
def clean_logs():
    cutoff = datetime.utcnow() - timedelta(days=30)
    deleted = LogEntry.query.filter(LogEntry.timestamp < cutoff).delete()
    db.session.commit()
    return jsonify({'success': True, 'deleted_count': deleted})

@routes.route('/api/system-status')
@login_required
def system_status():
    total_logs = LogEntry.query.count()
    active_threats = ThreatDetection.query.filter_by(status='ACTIVE').count()
    return jsonify({
        'status': 'Online',
        'log_monitoring': 'Active',
        'discord_alerts': 'Enabled',
        'total_logs': total_logs,
        'active_threats': active_threats
    })

@routes.route('/api/threat/<int:threat_id>')
@login_required
def get_threat(threat_id):
    threat = ThreatDetection.query.get_or_404(threat_id)
    return jsonify({
        'id': threat.id,
        'threat_type': threat.threat_type,
        'severity': threat.severity,
        'status': threat.status,
        'source_ip': threat.source_ip,
        'target': threat.target,
        'timestamp': threat.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        'description': threat.description if hasattr(threat, 'description') else 'N/A'
    })

@routes.route('/api/threat/<int:threat_id>/resolve', methods=['POST'])
@login_required
@admin_required
def resolve_threat(threat_id):
    threat = ThreatDetection.query.get_or_404(threat_id)
    threat.status = 'RESOLVED'
    db.session.commit()
    return jsonify({'success': True})

@routes.route('/api/resolve-old-threats', methods=['POST'])
@login_required
@admin_required
def resolve_old_threats():
    cutoff = datetime.utcnow() - timedelta(days=180)
    resolved = ThreatDetection.query.filter(
        ThreatDetection.timestamp < cutoff,
        ThreatDetection.status != 'RESOLVED'
    ).update({'status': 'RESOLVED'})
    db.session.commit()
    return jsonify({'success': True, 'resolved_count': resolved})

@routes.route('/api/simulate-threat', methods=['POST'])
@login_required
@admin_required
def simulate_threat():
    import random
    threat_types = ['Brute Force', 'SQL Injection', 'XSS Attack', 'Port Scan', 'DDoS Attempt']
    severities = ['low', 'medium', 'high', 'critical']
    statuses = ['ACTIVE', 'ACTIVE', 'ACTIVE', 'RESOLVED']

    threat_type = random.choice(threat_types)
    severity = random.choice(severities)
    source_ip = f'192.168.{random.randint(1,255)}.{random.randint(1,255)}'
    target = f'host{random.randint(0,20)}.local'
    status = random.choice(statuses)

    threat = ThreatDetection(
        threat_type=threat_type,
        severity=severity,
        source_ip=source_ip,
        target=target,
        status=status,
        timestamp=datetime.utcnow()
    )
    db.session.add(threat)
    db.session.commit()

    try:
        notifier = DiscordNotifier()
        notifier.send_threat_alert({
            'threat_type': threat_type,
            'severity': severity,
            'source_ip': source_ip,
            'target': target,
            'description': f'Simulated {threat_type} detected from {source_ip}',
            'timestamp': datetime.utcnow(),
            'log_entries': []
        })
    except Exception as e:
        print(f"Discord notification failed: {e}")

    return jsonify({'status': 'success', 'message': 'Threat generated'})

@routes.route('/api/alerting-stats')
@login_required
def alerting_stats():
    cutoff = datetime.utcnow() - timedelta(days=30)

    total_alerts = ThreatDetection.query.filter(
        ThreatDetection.timestamp >= cutoff
    ).count()

    severity_data = db.session.query(
        ThreatDetection.severity,
        func.count(ThreatDetection.id)
    ).filter(ThreatDetection.timestamp >= cutoff) \
        .group_by(ThreatDetection.severity).all()

    severity_breakdown = {sev: count for sev, count in severity_data}

    last_alert = db.session.query(
        func.max(ThreatDetection.timestamp)
    ).filter(ThreatDetection.timestamp >= cutoff).scalar()

    return jsonify({
        "total_alerts_sent": total_alerts,
        "severity_counts": severity_breakdown,
        "last_alert_sent": last_alert.isoformat() if last_alert else None,
        "timestamp": datetime.utcnow().isoformat()
    })
