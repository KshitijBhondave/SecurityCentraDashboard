import os
from datetime import timedelta

class Config:
    """Base configuration class"""
    
    # Flask settings
    SECRET_KEY = os.environ.get('SESSION_SECRET', 'dev-secret-key-change-in-production')
    
    # Database settings
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', 'sqlite:///loganalyzer.db')
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_recycle': 300,
        'pool_pre_ping': True,
    }
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Discord settings
    DISCORD_WEBHOOK_URL = os.environ.get(
        'DISCORD_WEBHOOK_URL',
        os.getenv('DISCORD_WEBHOOK_URL', '')
    )
    
    # Log monitoring settings
    LOG_MONITORING_PATHS = [
        '/var/log',
        './logs',
        '/var/log/apache2',
        '/var/log/nginx',
    ]
    
    # Threat detection settings
    BRUTE_FORCE_THRESHOLD = 5  # Failed attempts
    BRUTE_FORCE_WINDOW = 300   # seconds
    PORT_SCAN_THRESHOLD = 10   # ports
    PORT_SCAN_WINDOW = 60      # seconds
    HIGH_VOLUME_THRESHOLD = 100  # requests
    HIGH_VOLUME_WINDOW = 60      # seconds
    
    # Alert settings
    ALERT_BATCH_SIZE = 10
    ALERT_COOLDOWN = 300  # seconds
    
    # Session settings
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    
    # Pagination settings
    LOGS_PER_PAGE = 50
    THREATS_PER_PAGE = 20
    USERS_PER_PAGE = 20
    
    # File upload settings
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB
    UPLOAD_FOLDER = './uploads'
    
    # Security settings
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600  # 1 hour
    
    # Rate limiting
    RATELIMIT_STORAGE_URL = 'redis://localhost:6379'
    RATELIMIT_DEFAULT = "100 per hour"
    
    # Logging
    LOG_LEVEL = 'INFO'
    LOG_FORMAT = '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'

class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False
    LOG_LEVEL = 'DEBUG'

class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False
    
    # Use more secure session settings
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Enhanced security headers
    FORCE_HTTPS = True
    HSTS_MAX_AGE = 31536000  # 1 year
    
class TestingConfig(Config):
    """Testing configuration"""
    TESTING = True
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False

# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
