from SecurityCentralDashboard.extensions import db, login_manager
from flask_login import UserMixin
from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash


class User(UserMixin, db.Model):
    __table_args__ = {'extend_existing': True}

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default='analyst')  # admin, analyst
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def is_admin(self):
        return self.role == 'admin'

    def __repr__(self):
        return f'<User {self.username}>'


class LogEntry(db.Model):
    __table_args__ = {'extend_existing': True}

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    log_type = db.Column(db.String(50))  # apache, nginx, system
    source_file = db.Column(db.String(255))
    raw_log = db.Column(db.Text)
    parsed_data = db.Column(db.JSON)
    severity = db.Column(db.String(20))  # info, warning, error, critical

    def __repr__(self):
        return f'<LogEntry {self.id} - {self.log_type}>'


class ThreatDetection(db.Model):
    __table_args__ = {'extend_existing': True}

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    threat_type = db.Column(db.String(100))  # brute_force, port_scan, etc.
    severity = db.Column(db.String(20))  # low, medium, high, critical
    source_ip = db.Column(db.String(45))
    target = db.Column(db.String(255))
    description = db.Column(db.Text)
    log_entries = db.Column(db.JSON)  # Related log entry IDs
    status = db.Column(db.String(20), default='active')  # active, resolved, false_positive
    resolved_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    resolved_at = db.Column(db.DateTime)

    def __repr__(self):
        return f'<ThreatDetection {self.id} - {self.threat_type}>'


class AlertRule(db.Model):
    __table_args__ = {'extend_existing': True}

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    pattern = db.Column(db.Text)  # Regex pattern or rule definition
    severity = db.Column(db.String(20))
    is_active = db.Column(db.Boolean, default=True)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<AlertRule {self.name}>'


class DiscordAlert(db.Model):
    __table_args__ = {'extend_existing': True}

    id = db.Column(db.Integer, primary_key=True)
    threat_id = db.Column(db.Integer, db.ForeignKey('threat_detection.id'))
    webhook_url = db.Column(db.String(500))
    message = db.Column(db.Text)
    sent_at = db.Column(db.DateTime, default=datetime.utcnow)
    status = db.Column(db.String(20))  # sent, failed, pending

    def __repr__(self):
        return f'<DiscordAlert {self.id}>'
