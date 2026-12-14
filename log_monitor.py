import os
import time
import threading
from datetime import datetime, timedelta
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import logging
from typing import Dict, List, Optional

from app import app, db
from models import LogEntry, ThreatDetection, DiscordAlert
from log_analyzer import LogAnalyzer
from threat_detector import ThreatDetector
from discord_notifier import DiscordNotifier

class LogFileHandler(FileSystemEventHandler):
    """Handle log file changes"""
    
    def __init__(self, log_monitor):
        self.log_monitor = log_monitor
        self.last_processed = {}
    
    def on_modified(self, event):
        if event.is_directory:
            return
        
        if event.src_path.endswith('.log'):
            self.log_monitor.process_log_file(event.src_path)

class LogMonitor:
    """Monitor log files for changes and process them"""
    
    def __init__(self):
        self.log_analyzer = LogAnalyzer()
        self.threat_detector = ThreatDetector()
        self.discord_notifier = DiscordNotifier()
        self.observer = Observer()
        self.monitoring_paths = [
            '/var/log',
            './logs',
            '/var/log/apache2',
            '/var/log/nginx',
            '/var/log/auth.log'
        ]
        self.file_positions = {}
        self.batch_size = 100
        self.processing_interval = 30  # seconds
        self.last_batch_process = datetime.utcnow()
        self.log_batch = []
        self.is_running = False
        
        # Create logs directory if it doesn't exist
        os.makedirs('./logs', exist_ok=True)
        
        # Create sample log file for testing
        self._create_sample_log()
    
    def _create_sample_log(self):
        """Create a sample log file for testing"""
        sample_log_path = './logs/sample.log'
        if not os.path.exists(sample_log_path):
            with open(sample_log_path, 'w') as f:
                f.write(f'127.0.0.1 - - [{datetime.utcnow().strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET / HTTP/1.1" 200 2326\n')
    
    def start_monitoring(self):
        """Start monitoring log files"""
        self.is_running = True
        
        # Set up file system monitoring
        handler = LogFileHandler(self)
        
        for path in self.monitoring_paths:
            if os.path.exists(path):
                self.observer.schedule(handler, path, recursive=True)
                logging.info(f"Started monitoring {path}")
        
        self.observer.start()
        
        # Start batch processing thread
        batch_thread = threading.Thread(target=self._batch_processor, daemon=True)
        batch_thread.start()
        
        # Initial scan of existing log files
        self._scan_existing_logs()
        
        logging.info("Log monitoring started")
    
    def stop_monitoring(self):
        """Stop monitoring log files"""
        self.is_running = False
        self.observer.stop()
        self.observer.join()
        logging.info("Log monitoring stopped")
    
    def _scan_existing_logs(self):
        """Scan existing log files for recent entries"""
        for path in self.monitoring_paths:
            if os.path.exists(path):
                for root, dirs, files in os.walk(path):
                    for file in files:
                        if file.endswith('.log'):
                            file_path = os.path.join(root, file)
                            try:
                                self.process_log_file(file_path, initial_scan=True)
                            except Exception as e:
                                logging.error(f"Error processing {file_path}: {e}")
    
    def process_log_file(self, file_path: str, initial_scan: bool = False):
        """Process a single log file"""
        try:
            if not os.path.exists(file_path):
                return
            
            # Get file size and last position
            current_size = os.path.getsize(file_path)
            last_position = self.file_positions.get(file_path, 0)
            
            # Skip if file hasn't grown
            if current_size <= last_position and not initial_scan:
                return
            
            # Read new content
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                if not initial_scan:
                    f.seek(last_position)
                else:
                    # For initial scan, only read last 1000 lines
                    f.seek(max(0, current_size - 50000))
                
                new_content = f.read()
                self.file_positions[file_path] = f.tell()
            
            if new_content.strip():
                # Detect log type
                log_type = self._detect_log_type(file_path)
                
                # Parse log entries
                parsed_entries = self.log_analyzer.analyze_log(new_content, log_type)
                
                # Add to batch for processing
                for entry in parsed_entries:
                    entry['source_file'] = file_path
                    self.log_batch.append(entry)
                
                logging.info(f"Processed {len(parsed_entries)} entries from {file_path}")
        
        except Exception as e:
            logging.error(f"Error processing log file {file_path}: {e}")
    
    def _detect_log_type(self, file_path: str) -> str:
        """Detect log type based on file path"""
        file_path_lower = file_path.lower()
        
        if 'apache' in file_path_lower or 'httpd' in file_path_lower:
            return 'apache'
        elif 'nginx' in file_path_lower:
            return 'nginx'
        elif any(term in file_path_lower for term in ['auth', 'syslog', 'messages', 'secure']):
            return 'system'
        else:
            return 'system'  # Default to system log
    
    def _batch_processor(self):
        """Process log entries in batches"""
        while self.is_running:
            try:
                current_time = datetime.utcnow()
                
                # Process batch if enough time has passed or batch is large
                if (current_time - self.last_batch_process).total_seconds() >= self.processing_interval or \
                   len(self.log_batch) >= self.batch_size:
                    
                    if self.log_batch:
                        self._process_batch()
                        self.last_batch_process = current_time
                
                time.sleep(5)  # Check every 5 seconds
            
            except Exception as e:
                logging.error(f"Error in batch processor: {e}")
                time.sleep(10)
    
    def _process_batch(self):
        """Process a batch of log entries"""
        if not self.log_batch:
            return
        
        try:
            with app.app_context():
                # Store log entries in database
                stored_entries = []
                for entry_data in self.log_batch[:self.batch_size]:
                    log_entry = LogEntry(
                        log_type=entry_data.get('log_type', 'unknown'),
                        source_file=entry_data.get('source_file', ''),
                        raw_log=entry_data.get('raw_log', ''),
                        parsed_data=entry_data,
                        severity=entry_data.get('severity', 'info'),
                        timestamp=entry_data.get('timestamp', datetime.utcnow())
                    )
                    db.session.add(log_entry)
                    stored_entries.append(entry_data)
                
                db.session.commit()
                
                # Detect threats
                threats = self.threat_detector.detect_threats(stored_entries)
                
                # Store threats and send alerts
                for threat_data in threats:
                    threat = ThreatDetection(
                        threat_type=threat_data.get('threat_type', ''),
                        severity=threat_data.get('severity', 'medium'),
                        source_ip=threat_data.get('source_ip', ''),
                        target=threat_data.get('target', ''),
                        description=threat_data.get('description', ''),
                        log_entries=[entry.get('raw_log', '') for entry in threat_data.get('log_entries', [])],
                        timestamp=threat_data.get('timestamp', datetime.utcnow())
                    )
                    db.session.add(threat)
                    
                    # Send Discord alert
                    alert_sent = self.discord_notifier.send_threat_alert(threat_data)
                    
                    # Record alert attempt
                    discord_alert = DiscordAlert(
                        threat_id=threat.id,
                        webhook_url=self.discord_notifier.webhook_url,
                        message=threat_data.get('description', ''),
                        status='sent' if alert_sent else 'failed'
                    )
                    db.session.add(discord_alert)
                
                db.session.commit()
                
                logging.info(f"Processed batch: {len(stored_entries)} log entries, {len(threats)} threats detected")
                
                # Clear processed entries
                self.log_batch = self.log_batch[self.batch_size:]
        
        except Exception as e:
            logging.error(f"Error processing batch: {e}")
            db.session.rollback()
    
    def add_monitoring_path(self, path: str):
        """Add a new path to monitor"""
        if path not in self.monitoring_paths:
            self.monitoring_paths.append(path)
            if os.path.exists(path) and self.observer.is_alive():
                handler = LogFileHandler(self)
                self.observer.schedule(handler, path, recursive=True)
                logging.info(f"Added monitoring path: {path}")
    
    def get_monitoring_status(self) -> Dict:
        """Get current monitoring status"""
        return {
            'is_running': self.is_running,
            'monitored_paths': self.monitoring_paths,
            'files_monitored': len(self.file_positions),
            'batch_size': len(self.log_batch),
            'last_processed': self.last_batch_process.isoformat() if self.last_batch_process else None
        }
    
    def simulate_log_entry(self, log_type: str = 'apache'):
        """Simulate a log entry for testing"""
        sample_logs = {
            'apache': f'192.168.1.100 - - [{datetime.utcnow().strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET /admin HTTP/1.1" 401 2326',
            'nginx': f'192.168.1.100 - - [{datetime.utcnow().strftime("%d/%b/%Y:%H:%M:%S")} +0000] "POST /login HTTP/1.1" 403 1234 "-" "curl/7.68.0"',
            'system': f'{datetime.utcnow().strftime("%b %d %H:%M:%S")} server sshd[12345]: Failed password for root from 192.168.1.100 port 22 ssh2'
        }
        
        log_content = sample_logs.get(log_type, sample_logs['apache'])
        
        # Write to sample log file
        with open('./logs/sample.log', 'a') as f:
            f.write(log_content + '\n')
        
        logging.info(f"Simulated {log_type} log entry")
