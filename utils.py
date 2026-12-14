import hashlib
import secrets
import string
from datetime import datetime, timedelta
from typing import Optional, Dict, List
import re

def generate_secure_token(length: int = 32) -> str:
    """Generate a secure random token"""
    alphabet = string.ascii_letters + string.digits
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def hash_password(password: str) -> str:
    """Hash a password using SHA-256 with salt"""
    salt = secrets.token_hex(32)
    password_hash = hashlib.sha256((password + salt).encode()).hexdigest()
    return f"{salt}:{password_hash}"

def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against stored hash"""
    try:
        salt, password_hash = stored_hash.split(':')
        return hashlib.sha256((password + salt).encode()).hexdigest() == password_hash
    except ValueError:
        return False

def validate_ip_address(ip: str) -> bool:
    """Validate IP address format"""
    ipv4_pattern = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$')
    ipv6_pattern = re.compile(r'^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$')
    
    return bool(ipv4_pattern.match(ip) or ipv6_pattern.match(ip))

def format_timestamp(timestamp: Optional[datetime]) -> str:
    """Format timestamp for display"""
    if not timestamp:
        return "N/A"
    return timestamp.strftime("%Y-%m-%d %H:%M:%S")

def format_duration(seconds: int) -> str:
    """Format duration in seconds to human readable format"""
    if seconds < 60:
        return f"{seconds}s"
    elif seconds < 3600:
        minutes = seconds // 60
        return f"{minutes}m {seconds % 60}s"
    else:
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        return f"{hours}h {minutes}m"

def sanitize_log_entry(log_entry: str) -> str:
    """Sanitize log entry for safe display"""
    # Remove potential XSS vectors
    log_entry = re.sub(r'<[^>]+>', '', log_entry)
    
    # Limit length
    if len(log_entry) > 1000:
        log_entry = log_entry[:1000] + "..."
    
    return log_entry

def extract_domain_from_url(url: str) -> Optional[str]:
    """Extract domain from URL"""
    domain_pattern = re.compile(r'https?://([^/]+)')
    match = domain_pattern.match(url)
    return match.group(1) if match else None

def is_private_ip(ip: str) -> bool:
    """Check if IP address is private"""
    private_ranges = [
        re.compile(r'^10\.'),
        re.compile(r'^172\.(1[6-9]|2[0-9]|3[01])\.'),
        re.compile(r'^192\.168\.'),
        re.compile(r'^127\.'),
        re.compile(r'^169\.254\.'),
        re.compile(r'^::1$'),
        re.compile(r'^fe80:')
    ]
    
    return any(pattern.match(ip) for pattern in private_ranges)

def calculate_threat_score(threat_data: Dict) -> int:
    """Calculate threat score based on various factors"""
    score = 0
    
    # Base score by severity
    severity_scores = {
        'low': 10,
        'medium': 25,
        'high': 50,
        'critical': 100
    }
    
    score += severity_scores.get(threat_data.get('severity', 'medium'), 25)
    
    # Additional factors
    if threat_data.get('source_ip') and not is_private_ip(threat_data['source_ip']):
        score += 10  # External IP
    
    log_entries = threat_data.get('log_entries', [])
    if len(log_entries) > 10:
        score += 20  # High volume
    
    threat_type = threat_data.get('threat_type', '').lower()
    if 'brute' in threat_type or 'attack' in threat_type:
        score += 15  # Attack-related
    
    return min(score, 100)  # Cap at 100

def format_bytes(bytes_count: int) -> str:
    """Format bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_count < 1024.0:
            return f"{bytes_count:.1f} {unit}"
        bytes_count /= 1024.0
    return f"{bytes_count:.1f} PB"

def parse_user_agent(user_agent: str) -> Dict[str, str]:
    """Parse user agent string"""
    # Simple user agent parsing
    result = {
        'browser': 'Unknown',
        'os': 'Unknown',
        'device': 'Desktop'
    }
    
    if not user_agent:
        return result
    
    ua_lower = user_agent.lower()
    
    # Browser detection
    if 'chrome' in ua_lower:
        result['browser'] = 'Chrome'
    elif 'firefox' in ua_lower:
        result['browser'] = 'Firefox'
    elif 'safari' in ua_lower:
        result['browser'] = 'Safari'
    elif 'edge' in ua_lower:
        result['browser'] = 'Edge'
    elif 'curl' in ua_lower:
        result['browser'] = 'curl'
    elif 'wget' in ua_lower:
        result['browser'] = 'wget'
    
    # OS detection
    if 'windows' in ua_lower:
        result['os'] = 'Windows'
    elif 'mac' in ua_lower or 'darwin' in ua_lower:
        result['os'] = 'macOS'
    elif 'linux' in ua_lower:
        result['os'] = 'Linux'
    elif 'android' in ua_lower:
        result['os'] = 'Android'
        result['device'] = 'Mobile'
    elif 'iphone' in ua_lower or 'ipad' in ua_lower:
        result['os'] = 'iOS'
        result['device'] = 'Mobile'
    
    return result

def get_geolocation_info(ip: str) -> Dict[str, str]:
    """Get geolocation info for IP address (placeholder)"""
    # In a real implementation, this would use a geolocation service
    return {
        'country': 'Unknown',
        'region': 'Unknown',
        'city': 'Unknown',
        'isp': 'Unknown'
    }
