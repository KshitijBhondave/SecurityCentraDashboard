"""
Severity Mapping System

Converts vendor-specific severity ratings to unified severity levels:
informational > low > medium > high > critical
"""

import logging
from typing import Dict, Optional, Union
from enum import Enum


class SeverityLevel(Enum):
    """Unified severity levels"""
    INFORMATIONAL = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class SeverityMapper:
    """Maps vendor-specific severity ratings to unified severity levels"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Apache/Nginx log level mappings
        self.apache_mapping = {
            'emerg': SeverityLevel.CRITICAL,
            'alert': SeverityLevel.CRITICAL,
            'crit': SeverityLevel.CRITICAL,
            'error': SeverityLevel.HIGH,
            'warn': SeverityLevel.MEDIUM,
            'notice': SeverityLevel.LOW,
            'info': SeverityLevel.INFORMATIONAL,
            'debug': SeverityLevel.INFORMATIONAL,
        }
        
        # Syslog severity mappings (RFC 3164)
        self.syslog_mapping = {
            0: SeverityLevel.CRITICAL,  # Emergency
            1: SeverityLevel.CRITICAL,  # Alert
            2: SeverityLevel.CRITICAL,  # Critical
            3: SeverityLevel.HIGH,      # Error
            4: SeverityLevel.MEDIUM,    # Warning
            5: SeverityLevel.LOW,       # Notice
            6: SeverityLevel.INFORMATIONAL,  # Informational
            7: SeverityLevel.INFORMATIONAL,  # Debug
        }
        
        # HTTP status code mappings
        self.http_status_mapping = {
            # 2xx Success
            200: SeverityLevel.INFORMATIONAL,
            201: SeverityLevel.INFORMATIONAL,
            202: SeverityLevel.INFORMATIONAL,
            204: SeverityLevel.INFORMATIONAL,
            
            # 3xx Redirection
            300: SeverityLevel.INFORMATIONAL,
            301: SeverityLevel.INFORMATIONAL,
            302: SeverityLevel.INFORMATIONAL,
            304: SeverityLevel.INFORMATIONAL,
            
            # 4xx Client Error
            400: SeverityLevel.MEDIUM,
            401: SeverityLevel.HIGH,      # Unauthorized - potential security issue
            403: SeverityLevel.HIGH,      # Forbidden - potential security issue
            404: SeverityLevel.LOW,       # Not Found
            405: SeverityLevel.MEDIUM,    # Method Not Allowed
            408: SeverityLevel.MEDIUM,    # Request Timeout
            429: SeverityLevel.HIGH,      # Too Many Requests - potential attack
            
            # 5xx Server Error
            500: SeverityLevel.HIGH,      # Internal Server Error
            501: SeverityLevel.MEDIUM,    # Not Implemented
            502: SeverityLevel.HIGH,      # Bad Gateway
            503: SeverityLevel.CRITICAL,  # Service Unavailable
            504: SeverityLevel.HIGH,      # Gateway Timeout
        }
        
        # Generic string mappings
        self.generic_mapping = {
            'informational': SeverityLevel.INFORMATIONAL,
            'info': SeverityLevel.INFORMATIONAL,
            'low': SeverityLevel.LOW,
            'minor': SeverityLevel.LOW,
            'medium': SeverityLevel.MEDIUM,
            'moderate': SeverityLevel.MEDIUM,
            'high': SeverityLevel.HIGH,
            'major': SeverityLevel.HIGH,
            'critical': SeverityLevel.CRITICAL,
            'severe': SeverityLevel.CRITICAL,
            'emergency': SeverityLevel.CRITICAL,
        }
        
        # Threat-specific mappings
        self.threat_mapping = {
            'brute_force': SeverityLevel.HIGH,
            'port_scan': SeverityLevel.MEDIUM,
            'suspicious_activity': SeverityLevel.MEDIUM,
            'high_volume': SeverityLevel.HIGH,
            'sql_injection': SeverityLevel.CRITICAL,
            'xss_attempt': SeverityLevel.HIGH,
            'directory_traversal': SeverityLevel.HIGH,
            'malware_detected': SeverityLevel.CRITICAL,
            'dos_attack': SeverityLevel.CRITICAL,
            'ddos_attack': SeverityLevel.CRITICAL,
        }
    
    def map_severity(self, 
                    severity_input: Union[str, int, None], 
                    context: str = 'generic') -> SeverityLevel:
        """
        Map severity input to unified severity level
        
        Args:
            severity_input: The severity value to map
            context: Context for mapping (apache, syslog, http_status, threat, generic)
            
        Returns:
            SeverityLevel: Unified severity level
        """
        if severity_input is None:
            return SeverityLevel.INFORMATIONAL
        
        # Convert to lowercase string for string-based mappings
        if isinstance(severity_input, str):
            severity_input = severity_input.lower().strip()
        
        try:
            # Choose mapping based on context
            if context == 'apache':
                return self.apache_mapping.get(severity_input, SeverityLevel.INFORMATIONAL)
            elif context == 'syslog':
                return self.syslog_mapping.get(severity_input, SeverityLevel.INFORMATIONAL)
            elif context == 'http_status':
                return self.http_status_mapping.get(severity_input, SeverityLevel.INFORMATIONAL)
            elif context == 'threat':
                return self.threat_mapping.get(severity_input, SeverityLevel.MEDIUM)
            else:
                # Generic mapping
                return self.generic_mapping.get(severity_input, SeverityLevel.INFORMATIONAL)
                
        except Exception as e:
            self.logger.warning(f"Error mapping severity '{severity_input}' in context '{context}': {e}")
            return SeverityLevel.INFORMATIONAL
    
    def get_severity_string(self, severity_level: SeverityLevel) -> str:
        """Get string representation of severity level"""
        return severity_level.name.lower()
    
    def get_severity_color(self, severity_level: SeverityLevel) -> str:
        """Get color code for severity level (for UI/Discord)"""
        colors = {
            SeverityLevel.INFORMATIONAL: '#17a2b8',  # Info blue
            SeverityLevel.LOW: '#28a745',            # Success green
            SeverityLevel.MEDIUM: '#ffc107',         # Warning yellow
            SeverityLevel.HIGH: '#fd7e14',           # Orange
            SeverityLevel.CRITICAL: '#dc3545',       # Danger red
        }
        return colors.get(severity_level, '#6c757d')  # Default gray
    
    def get_severity_priority(self, severity_level: SeverityLevel) -> int:
        """Get numeric priority for severity level (higher = more severe)"""
        return severity_level.value
    
    def should_alert(self, severity_level: SeverityLevel, alert_threshold: SeverityLevel = SeverityLevel.MEDIUM) -> bool:
        """Check if severity level should trigger an alert"""
        return severity_level.value >= alert_threshold.value
    
    def auto_detect_severity(self, log_data: Dict) -> SeverityLevel:
        """
        Auto-detect severity based on log data
        
        Args:
            log_data: Parsed log data dictionary
            
        Returns:
            SeverityLevel: Detected severity level
        """
        # Check for explicit severity in log data
        if 'severity' in log_data:
            return self.map_severity(log_data['severity'], 'generic')
        
        # Check HTTP status code
        if 'status_code' in log_data:
            try:
                status_code = int(log_data['status_code'])
                return self.map_severity(status_code, 'http_status')
            except (ValueError, TypeError):
                pass
        
        # Check log level (Apache/Nginx)
        if 'log_level' in log_data:
            return self.map_severity(log_data['log_level'], 'apache')
        
        # Check for error indicators in message
        message = log_data.get('message', '').lower()
        if any(keyword in message for keyword in ['error', 'fail', 'exception', 'critical']):
            return SeverityLevel.HIGH
        elif any(keyword in message for keyword in ['warn', 'warning']):
            return SeverityLevel.MEDIUM
        
        # Default to informational
        return SeverityLevel.INFORMATIONAL
    
    def get_severity_stats(self, log_entries: list) -> Dict[str, int]:
        """Get severity statistics for a list of log entries"""
        stats = {level.name.lower(): 0 for level in SeverityLevel}
        
        for entry in log_entries:
            if isinstance(entry, dict):
                severity = self.auto_detect_severity(entry)
            else:
                # Assume it's a database model with severity attribute
                severity_str = getattr(entry, 'severity', 'informational')
                severity = self.map_severity(severity_str, 'generic')
            
            stats[severity.name.lower()] += 1
        
        return stats
    
    def format_severity_for_discord(self, severity_level: SeverityLevel) -> str:
        """Format severity for Discord display with emoji"""
        emojis = {
            SeverityLevel.INFORMATIONAL: 'ℹ️',
            SeverityLevel.LOW: '🟢',
            SeverityLevel.MEDIUM: '🟡',
            SeverityLevel.HIGH: '🟠',
            SeverityLevel.CRITICAL: '🔴',
        }
        
        emoji = emojis.get(severity_level, '⚪')
        return f"{emoji} {severity_level.name.title()}"


# Global instance
severity_mapper = SeverityMapper()