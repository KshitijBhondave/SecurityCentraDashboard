import re
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from collections import defaultdict, Counter
import logging

class ThreatPattern:
    """Base class for threat detection patterns"""
    
    def __init__(self, name: str, severity: str, description: str):
        self.name = name
        self.severity = severity
        self.description = description
    
    def detect(self, log_entries: List[Dict]) -> List[Dict]:
        """Detect threats in log entries"""
        raise NotImplementedError

class BruteForceDetector(ThreatPattern):
    """Detect brute force login attempts"""
    
    def __init__(self, max_attempts: int = 5, time_window: int = 300):
        super().__init__("Brute Force Attack", "high", "Multiple failed login attempts from same IP")
        self.max_attempts = max_attempts
        self.time_window = time_window  # seconds
    
    def detect(self, log_entries: List[Dict]) -> List[Dict]:
        threats = []
        failed_attempts = defaultdict(list)
        
        for entry in log_entries:
            # Look for failed login attempts (status 401, 403, etc.)
            if entry.get('status') in [401, 403] or self._is_failed_auth(entry):
                ip = entry.get('ip')
                timestamp = entry.get('timestamp')
                
                if ip and timestamp:
                    failed_attempts[ip].append({
                        'timestamp': timestamp,
                        'entry': entry
                    })
        
        # Analyze failed attempts
        for ip, attempts in failed_attempts.items():
            # Sort by timestamp
            attempts.sort(key=lambda x: x['timestamp'])
            
            # Check for rapid failed attempts
            for i in range(len(attempts) - self.max_attempts + 1):
                window_start = attempts[i]['timestamp']
                window_end = attempts[i + self.max_attempts - 1]['timestamp']
                
                if (window_end - window_start).total_seconds() <= self.time_window:
                    threat = {
                        'threat_type': self.name,
                        'severity': self.severity,
                        'source_ip': ip,
                        'target': 'Authentication System',
                        'description': f"Detected {self.max_attempts} failed login attempts from {ip} within {self.time_window} seconds",
                        'timestamp': window_start,
                        'log_entries': [attempt['entry'] for attempt in attempts[i:i+self.max_attempts]]
                    }
                    threats.append(threat)
                    break
        
        return threats
    
    def _is_failed_auth(self, entry: Dict) -> bool:
        """Check if log entry indicates failed authentication"""
        message = entry.get('message', '').lower()
        uri = entry.get('uri', '').lower()
        
        failed_indicators = [
            'failed login', 'authentication failed', 'invalid credentials',
            'login failed', 'bad password', 'access denied'
        ]
        
        auth_endpoints = ['/login', '/auth', '/signin', '/wp-login.php']
        
        return (any(indicator in message for indicator in failed_indicators) or
                (any(endpoint in uri for endpoint in auth_endpoints) and entry.get('status') in [401, 403]))

class PortScanDetector(ThreatPattern):
    """Detect port scanning activities"""
    
    def __init__(self, min_ports: int = 10, time_window: int = 60):
        super().__init__("Port Scan", "medium", "Scanning multiple ports from same IP")
        self.min_ports = min_ports
        self.time_window = time_window  # seconds
    
    def detect(self, log_entries: List[Dict]) -> List[Dict]:
        threats = []
        ip_port_access = defaultdict(lambda: defaultdict(list))
        
        for entry in log_entries:
            ip = entry.get('ip')
            timestamp = entry.get('timestamp')
            uri = entry.get('uri', '')
            
            if ip and timestamp:
                # Extract port from URI or use default port
                port = self._extract_port(uri, entry.get('protocol', 'http'))
                ip_port_access[ip][port].append({
                    'timestamp': timestamp,
                    'entry': entry
                })
        
        # Analyze port access patterns
        for ip, ports in ip_port_access.items():
            if len(ports) >= self.min_ports:
                # Check if accesses are within time window
                all_accesses = []
                for port, accesses in ports.items():
                    all_accesses.extend(accesses)
                
                all_accesses.sort(key=lambda x: x['timestamp'])
                
                if len(all_accesses) >= self.min_ports:
                    window_start = all_accesses[0]['timestamp']
                    window_end = all_accesses[-1]['timestamp']
                    
                    if (window_end - window_start).total_seconds() <= self.time_window:
                        threat = {
                            'threat_type': self.name,
                            'severity': self.severity,
                            'source_ip': ip,
                            'target': f"Multiple ports ({len(ports)} ports scanned)",
                            'description': f"Detected access to {len(ports)} different ports from {ip} within {self.time_window} seconds",
                            'timestamp': window_start,
                            'log_entries': [access['entry'] for access in all_accesses[:20]]  # Limit to first 20
                        }
                        threats.append(threat)
        
        return threats
    
    def _extract_port(self, uri: str, protocol: str) -> int:
        """Extract port number from URI or return default"""
        port_match = re.search(r':(\d+)', uri)
        if port_match:
            return int(port_match.group(1))
        
        # Default ports
        default_ports = {
            'http': 80,
            'https': 443,
            'ftp': 21,
            'ssh': 22,
            'telnet': 23,
        }
        
        return default_ports.get(protocol.lower(), 80)

class SuspiciousActivityDetector(ThreatPattern):
    """Detect various suspicious activities"""
    
    def __init__(self):
        super().__init__("Suspicious Activity", "medium", "Suspicious patterns in log entries")
        
        # Suspicious patterns
        self.suspicious_patterns = [
            r'\.\./', r'etc/passwd', r'proc/self', r'cmd\.exe', r'powershell',
            r'<script', r'javascript:', r'eval\(', r'union\s+select',
            r'drop\s+table', r'xp_cmdshell', r'sp_executesql'
        ]
        
        # Suspicious user agents
        self.suspicious_agents = [
            'sqlmap', 'nikto', 'nmap', 'masscan', 'dirbuster',
            'burp', 'owasp', 'w3af', 'havij', 'hydra'
        ]
    
    def detect(self, log_entries: List[Dict]) -> List[Dict]:
        threats = []
        
        for entry in log_entries:
            threat_indicators = []
            
            # Check URI for suspicious patterns
            uri = entry.get('uri', '')
            for pattern in self.suspicious_patterns:
                if re.search(pattern, uri, re.IGNORECASE):
                    threat_indicators.append(f"Suspicious pattern in URI: {pattern}")
            
            # Check user agent
            user_agent = entry.get('user_agent', '').lower()
            for agent in self.suspicious_agents:
                if agent in user_agent:
                    threat_indicators.append(f"Suspicious user agent: {agent}")
            
            # Check for unusual status codes
            status = entry.get('status', 200)
            if status in [400, 404, 500] and len(uri) > 100:
                threat_indicators.append("Long URI with error status")
            
            # Check message for suspicious content
            message = entry.get('message', '').lower()
            for pattern in self.suspicious_patterns:
                if re.search(pattern, message, re.IGNORECASE):
                    threat_indicators.append(f"Suspicious pattern in message: {pattern}")
            
            if threat_indicators:
                threat = {
                    'threat_type': self.name,
                    'severity': self.severity,
                    'source_ip': entry.get('ip', 'unknown'),
                    'target': entry.get('uri', 'system'),
                    'description': f"Suspicious activity detected: {', '.join(threat_indicators)}",
                    'timestamp': entry.get('timestamp', datetime.utcnow()),
                    'log_entries': [entry]
                }
                threats.append(threat)
        
        return threats

class HighVolumeDetector(ThreatPattern):
    """Detect high volume requests from single IP"""
    
    def __init__(self, threshold: int = 100, time_window: int = 60):
        super().__init__("High Volume Traffic", "low", "Unusually high request volume from single IP")
        self.threshold = threshold
        self.time_window = time_window
    
    def detect(self, log_entries: List[Dict]) -> List[Dict]:
        threats = []
        ip_requests = defaultdict(list)
        
        for entry in log_entries:
            ip = entry.get('ip')
            timestamp = entry.get('timestamp')
            
            if ip and timestamp:
                ip_requests[ip].append({
                    'timestamp': timestamp,
                    'entry': entry
                })
        
        # Analyze request volume
        for ip, requests in ip_requests.items():
            if len(requests) >= self.threshold:
                requests.sort(key=lambda x: x['timestamp'])
                
                # Check if requests are within time window
                window_start = requests[0]['timestamp']
                window_end = requests[-1]['timestamp']
                
                if (window_end - window_start).total_seconds() <= self.time_window:
                    threat = {
                        'threat_type': self.name,
                        'severity': self.severity,
                        'source_ip': ip,
                        'target': 'Web Server',
                        'description': f"High volume traffic: {len(requests)} requests from {ip} within {self.time_window} seconds",
                        'timestamp': window_start,
                        'log_entries': [req['entry'] for req in requests[:10]]  # Limit to first 10
                    }
                    threats.append(threat)
        
        return threats

class ThreatDetector:
    """Main threat detection engine"""
    
    def __init__(self):
        self.detectors = [
            BruteForceDetector(),
            PortScanDetector(),
            SuspiciousActivityDetector(),
            HighVolumeDetector()
        ]
    
    def detect_threats(self, log_entries: List[Dict]) -> List[Dict]:
        """Run all threat detectors on log entries"""
        all_threats = []
        
        for detector in self.detectors:
            try:
                threats = detector.detect(log_entries)
                all_threats.extend(threats)
                logging.info(f"{detector.name} detected {len(threats)} threats")
            except Exception as e:
                logging.error(f"Error in {detector.name}: {e}")
        
        return all_threats
    
    def add_detector(self, detector: ThreatPattern):
        """Add custom threat detector"""
        self.detectors.append(detector)
    
    def remove_detector(self, detector_name: str):
        """Remove threat detector by name"""
        self.detectors = [d for d in self.detectors if d.name != detector_name]
