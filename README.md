# SecurityCentralDashboard

A web-based security monitoring dashboard built with Flask. This project is my hands-on way of applying what I've been learning in cybersecurity. Log monitoring, threat detection, role-based access, alerting pipelines, and SOC-style workflows. It started as a Replit project and I later rebuilt and debugged it to run locally.

## What It Does

SecurityCentralDashboard ingests and displays security log data, detects threats, and sends real-time alerts to Discord when thresholds are exceeded. The workflow mirrors a simplified SOC environment:

- Logs come in
- Threats are flagged
- Analysts investigate and resolve them through the UI

## Project Background

I currently work as a Digital Support Analyst and am actively pursuing a career in cybersecurity.

It's not perfect, but it's a strong starting point and a foundation I plan to keep improving.

## Screenshots

### Login
![Login](screenshots/Login_Page.jpg)

### Dashboard
![Dashboard](screenshots/Dashboard.jpg)

### Log Viewer
![Logs](screenshots/Logs.jpg)

### Threat Detections
![Threats](screenshots/Threats.jpg)

### Admin Panel
![Admin Panel](screenshots/Admin_Panel.jpg)

### Alert Configuration
![Configure Modal](screenshots/Configure_Modal.jpg)

### Discord Alerts
![Discord Alerts](screenshots/Discord_Alerts.jpg)

## Features

### Dashboard
- Live stats: logs in the last 24 hours, active threats, system status
- 24-hour activity chart showing log and threat volume over time
- Recent threats table with severity badges and status
- Rolling 30-day alerting stats with severity breakdown

### Log Management
- Paginated log viewer with search, filter by type and severity
- Per-log detail modal showing parsed data and raw log entry
- CSV export of all log data
- Automatic cleanup of logs older than 30 days

### Threat Detection
- Paginated threat table with status, severity, source IP, and target
- Filter by status, severity, and source IP
- Per-threat detail modal
- Individual Resolve button on each active threat (admin only)
- Bulk resolve for threats older than 180 days

### Alerting
- Discord webhook integration for real-time alerts
- Threshold-based log alerts (default: 25 logs/hour)
- Rich formatted threat alerts with severity color coding
- Configurable webhook URL and alert threshold from the UI

### Admin Panel
- User management: create, edit, delete users with role assignment
- Simulate log entries and threat events for testing
- Test webhook connectivity
- Export data, clean old logs, resolve old threats
- System information panel

### Security
- Flask-Login authentication with session management
- Role-based access control (admin / analyst)
- CSRF protection via Flask-WTF
- Secrets managed via environment variables (no hardcoded credentials)

## Tech Stack

- **Backend:** Python, Flask, SQLAlchemy
- **Database:** PostgreSQL (SQLite for local dev)
- **Frontend:** Bootstrap 5, Feather Icons, Chart.js
- **Auth:** Flask-Login, Flask-WTF
- **Alerting:** Discord Webhooks
- **Other:** python-dotenv, Werkzeug

## Setup

1. Clone the repo
```bash
git clone https://github.com/J-Shire/SecurityCentralDashboard.git
cd SecurityCentralDashboard
```

2. Install dependencies
```bash
pip install -r requirements.txt
```

3. Create a `.env` file in the `SecurityCentralDashboard/` folder
```
DISCORD_WEBHOOK_URL=your_discord_webhook_url_here
```

4. Run the app
```bash
python SecurityCentralDashboard/app.py
```

5. Visit `http://127.0.0.1:5000` and complete the setup to create your admin account

---

*Built with Flask & Bootstrap*
