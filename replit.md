# Log Analyzer - Security Monitoring System

## Overview

This is a Flask-based web application for real-time log analysis and security threat detection. The system monitors log files, analyzes them for security threats, and provides a web-based dashboard for administrators and analysts to review logs and manage security alerts.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture
- **Framework**: Flask with Jinja2 templates
- **UI Framework**: Bootstrap 5 (dark theme)
- **Icons**: Feather Icons
- **Charts**: Chart.js for data visualization
- **Styling**: Custom CSS with dark theme support

### Backend Architecture
- **Framework**: Flask (Python web framework)
- **Database ORM**: SQLAlchemy with declarative base
- **Authentication**: Flask-Login for session management
- **Forms**: Flask-WTF for form handling and validation
- **Security**: Role-based access control (admin/analyst roles)

### Data Storage Solutions
- **Primary Database**: SQLite (default) with PostgreSQL support via DATABASE_URL
- **ORM**: SQLAlchemy with declarative base model
- **Session Management**: Flask sessions with configurable lifetime
- **Data Models**: Users, LogEntry, ThreatDetection, AlertRule, DiscordAlert

## Key Components

### Authentication & Authorization
- **User Management**: Role-based system with admin and analyst roles
- **Session Security**: Secure session keys and configurable timeouts
- **Access Control**: Route-level permissions with admin_required decorator
- **Initial Setup**: First-time admin account creation workflow

### Log Processing Engine
- **Log Parsers**: Modular parsers for Apache, Nginx, and system logs
- **Real-time Monitoring**: File system watcher using watchdog library
- **Batch Processing**: Configurable batch sizes for efficient processing
- **Pattern Recognition**: Regex-based log parsing with extensible parser classes

### Threat Detection System
- **Detection Patterns**: Pluggable threat detection classes
- **Brute Force Detection**: Configurable thresholds for failed login attempts
- **Port Scanning Detection**: Network scan pattern recognition
- **High Volume Detection**: Traffic spike identification
- **Custom Rules**: Admin-configurable alert rules

### Discord Integration
- **Webhook Notifications**: Real-time alerts via Discord webhooks
- **Batch Alerting**: Grouped notifications to prevent spam
- **Error Handling**: Retry logic and fallback mechanisms
- **Alert Management**: Cooldown periods and rate limiting

## Data Flow

1. **Log Ingestion**: File system watcher monitors configured log directories
2. **Parsing**: Raw log lines processed through appropriate parsers
3. **Storage**: Parsed logs stored in database with metadata
4. **Analysis**: Threat detection engine analyzes log patterns
5. **Alerting**: Threats trigger Discord notifications and database records
6. **Dashboard**: Web interface displays real-time data and historical trends

## External Dependencies

### Required Python Packages
- Flask ecosystem (Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF)
- SQLAlchemy for database operations
- Watchdog for file system monitoring
- Requests for Discord webhook integration
- WTForms for form validation
- Werkzeug for security utilities

### External Services
- **Discord Webhooks**: For real-time security alerts
- **Database**: SQLite (default) or PostgreSQL via DATABASE_URL
- **Log Sources**: Apache, Nginx, system logs from configured paths

## Deployment Strategy

### Environment Configuration
- **Database**: Configurable via DATABASE_URL environment variable
- **Security**: SESSION_SECRET for secure sessions
- **Discord**: DISCORD_WEBHOOK_URL for notifications
- **Monitoring**: Configurable log paths and thresholds

### Production Considerations
- **WSGI**: ProxyFix middleware for reverse proxy deployment
- **Database**: Connection pooling with health checks
- **Logging**: Configurable log levels and output
- **Security**: Environment-based secrets management

### Scalability Features
- **Batch Processing**: Configurable batch sizes for log processing
- **Connection Pooling**: Database connection management
- **Background Tasks**: Threaded log monitoring separate from web interface
- **Pagination**: Efficient data display with configurable page sizes

### File Structure
- **Templates**: Jinja2 templates in templates/ directory
- **Static Assets**: CSS/JS in static/ directory
- **Configuration**: Environment-based configuration management
- **Modular Design**: Separate modules for different functionality (parsers, detectors, notifiers)

The application follows a modular architecture with clear separation of concerns, making it easy to extend with new log parsers, threat detection patterns, and notification channels.