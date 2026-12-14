import re
import json
from datetime import datetime
from typing import Dict, List, Optional, Tuple
import logging

class LogParser:
    """Base class for log parsers"""
    
    def parse(self, log_line: str) -> Optional[Dict]:
        """Parse a log line and return structured data"""
        raise NotImplementedError

class ApacheLogParser(LogParser):
    """Parser for Apache Common Log Format and Combined Log Format"""
    
    # Common Log Format: IP - - [timestamp] "method uri protocol" status size
    COMMON_LOG_PATTERN = re.compile(
        r'^(\S+) \S+ \S+ \[(.*?)\] "(\S+) (\S+) (\S+)" (\d+) (\S+)'
    )
    
    # Combined Log Format: includes referer and user agent
    COMBINED_LOG_PATTERN = re.compile(
        r'^(\S+) \S+ \S+ \[(.*?)\] "(\S+) (\S+) (\S+)" (\d+) (\S+) "(.*?)" "(.*?)"'
    )
    
    def parse(self, log_line: str) -> Optional[Dict]:
        # Try combined format first
        match = self.COMBINED_LOG_PATTERN.match(log_line)
        if match:
            return {
                'ip': match.group(1),
                'timestamp': self._parse_timestamp(match.group(2)),
                'method': match.group(3),
                'uri': match.group(4),
                'protocol': match.group(5),
                'status': int(match.group(6)),
                'size': match.group(7),
                'referer': match.group(8),
                'user_agent': match.group(9)
            }
        
        # Try common format
        match = self.COMMON_LOG_PATTERN.match(log_line)
        if match:
            return {
                'ip': match.group(1),
                'timestamp': self._parse_timestamp(match.group(2)),
                'method': match.group(3),
                'uri': match.group(4),
                'protocol': match.group(5),
                'status': int(match.group(6)),
                'size': match.group(7)
            }
        
        return None
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse Apache timestamp format"""
        try:
            return datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
        except ValueError:
            try:
                return datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S')
            except ValueError:
                return datetime.utcnow()

class NginxLogParser(LogParser):
    """Parser for Nginx access logs"""
    
    # Nginx default log format
    LOG_PATTERN = re.compile(
        r'^(\S+) - (\S+) \[(.*?)\] "(\S+) (\S+) (\S+)" (\d+) (\d+) "(.*?)" "(.*?)"'
    )
    
    def parse(self, log_line: str) -> Optional[Dict]:
        match = self.LOG_PATTERN.match(log_line)
        if match:
            return {
                'ip': match.group(1),
                'user': match.group(2),
                'timestamp': self._parse_timestamp(match.group(3)),
                'method': match.group(4),
                'uri': match.group(5),
                'protocol': match.group(6),
                'status': int(match.group(7)),
                'size': int(match.group(8)),
                'referer': match.group(9),
                'user_agent': match.group(10)
            }
        return None
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse Nginx timestamp format"""
        try:
            return datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
        except ValueError:
            try:
                return datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S')
            except ValueError:
                return datetime.utcnow()

class SystemLogParser(LogParser):
    """Parser for system logs (syslog format)"""
    
    # Syslog format: timestamp hostname process[pid]: message
    SYSLOG_PATTERN = re.compile(
        r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)'
    )
    
    def parse(self, log_line: str) -> Optional[Dict]:
        match = self.SYSLOG_PATTERN.match(log_line)
        if match:
            return {
                'timestamp': self._parse_timestamp(match.group(1)),
                'hostname': match.group(2),
                'process': match.group(3),
                'pid': match.group(4),
                'message': match.group(5)
            }
        return None
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse syslog timestamp format"""
        try:
            # Add current year since syslog doesn't include it
            current_year = datetime.now().year
            return datetime.strptime(f"{current_year} {timestamp_str}", '%Y %b %d %H:%M:%S')
        except ValueError:
            return datetime.utcnow()

class LogAnalyzer:
    """Main log analyzer class"""
    
    def __init__(self):
        self.parsers = {
            'apache': ApacheLogParser(),
            'nginx': NginxLogParser(),
            'system': SystemLogParser()
        }
    
    def analyze_log(self, log_content: str, log_type: str) -> List[Dict]:
        """Analyze log content and return parsed entries"""
        if log_type not in self.parsers:
            logging.warning(f"Unknown log type: {log_type}")
            return []
        
        parser = self.parsers[log_type]
        parsed_entries = []
        
        for line in log_content.strip().split('\n'):
            if not line.strip():
                continue
                
            try:
                parsed = parser.parse(line)
                if parsed:
                    parsed['raw_log'] = line
                    parsed['log_type'] = log_type
                    parsed['severity'] = self._determine_severity(parsed, log_type)
                    parsed_entries.append(parsed)
                else:
                    logging.warning(f"Failed to parse line: {line}")
            except Exception as e:
                logging.error(f"Error parsing line '{line}': {e}")
        
        return parsed_entries
    
    def _determine_severity(self, parsed_data: Dict, log_type: str) -> str:
        """Determine log severity based on parsed data"""
        if log_type in ['apache', 'nginx']:
            status = parsed_data.get('status', 200)
            if status >= 500:
                return 'error'
            elif status >= 400:
                return 'warning'
            else:
                return 'info'
        
        elif log_type == 'system':
            message = parsed_data.get('message', '').lower()
            if any(word in message for word in ['error', 'fail', 'critical']):
                return 'error'
            elif any(word in message for word in ['warning', 'warn']):
                return 'warning'
            else:
                return 'info'
        
        return 'info'
    
    def get_parser(self, log_type: str) -> Optional[LogParser]:
        """Get parser for specific log type"""
        return self.parsers.get(log_type)
    
    def detect_log_type(self, log_content: str) -> str:
        """Auto-detect log type based on content"""
        sample_lines = log_content.strip().split('\n')[:10]
        
        for line in sample_lines:
            if not line.strip():
                continue
                
            # Try each parser
            for log_type, parser in self.parsers.items():
                try:
                    if parser.parse(line):
                        return log_type
                except Exception:
                    continue
        
        return 'unknown'
