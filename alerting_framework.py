"""
Comprehensive Alerting Framework

Manages threat detection, severity mapping, and notification dispatch
across multiple channels (Discord, email, etc.)
"""

import logging
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set
from collections import defaultdict
import threading
import json

# Import models lazily to avoid circular imports
from discord_notifier import DiscordNotifier
from severity_mapper import severity_mapper, SeverityLevel


class AlertingRule:
    """Represents an alerting rule with conditions and actions"""
    
    def __init__(self, 
                 name: str,
                 conditions: Dict,
                 actions: List[str],
                 severity_threshold: SeverityLevel = SeverityLevel.MEDIUM,
                 cooldown_minutes: int = 5,
                 enabled: bool = True):
        self.name = name
        self.conditions = conditions
        self.actions = actions
        self.severity_threshold = severity_threshold
        self.cooldown_minutes = cooldown_minutes
        self.enabled = enabled
        self.last_triggered = None


class AlertingFramework:
    """Main alerting framework that manages threat detection and notifications"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.discord_notifier = DiscordNotifier()
        
        # Alert management
        self.alert_rules = []
        self.alert_queue = []
        self.processing_lock = threading.Lock()
        
        # Rate limiting and deduplication
        self.alert_cache = {}  # For deduplication
        self.rate_limits = defaultdict(list)  # For rate limiting
        
        # Batch processing
        self.batch_size = 10
        self.batch_timeout = 30  # seconds
        self.last_batch_time = datetime.utcnow()
        
        # Alert statistics
        self.alert_stats = {
            'total_alerts': 0,
            'alerts_sent': 0,
            'alerts_suppressed': 0,
            'alerts_failed': 0,
            'by_severity': defaultdict(int),
            'by_type': defaultdict(int)
        }
        
        # Initialize default rules
        self._setup_default_rules()
        
        # Start background processing
        self._start_background_processor()
    
    def _setup_default_rules(self):
        """Setup default alerting rules"""
        
        # Critical threats - immediate alerts
        self.alert_rules.append(AlertingRule(
            name="Critical Threats",
            conditions={
                'severity': [SeverityLevel.CRITICAL],
                'threat_types': ['sql_injection', 'malware_detected', 'dos_attack', 'ddos_attack']
            },
            actions=['discord', 'log'],
            severity_threshold=SeverityLevel.CRITICAL,
            cooldown_minutes=1,
            enabled=True
        ))
        
        # High severity threats
        self.alert_rules.append(AlertingRule(
            name="High Severity Threats",
            conditions={
                'severity': [SeverityLevel.HIGH],
                'threat_types': ['brute_force', 'high_volume', 'xss_attempt']
            },
            actions=['discord', 'log'],
            severity_threshold=SeverityLevel.HIGH,
            cooldown_minutes=5,
            enabled=True
        ))
        
        # Medium severity threats - batch alerts
        self.alert_rules.append(AlertingRule(
            name="Medium Severity Threats",
            conditions={
                'severity': [SeverityLevel.MEDIUM],
                'threat_types': ['port_scan', 'suspicious_activity']
            },
            actions=['discord_batch', 'log'],
            severity_threshold=SeverityLevel.MEDIUM,
            cooldown_minutes=15,
            enabled=True
        ))
        
        # System health alerts
        self.alert_rules.append(AlertingRule(
            name="System Health",
            conditions={
                'event_types': ['system_start', 'system_stop', 'error', 'warning']
            },
            actions=['discord', 'log'],
            severity_threshold=SeverityLevel.LOW,
            cooldown_minutes=10,
            enabled=True
        ))
    
    def process_threat(self, threat_data: Dict) -> bool:
        """
        Process a detected threat and determine if alerts should be sent
        
        Args:
            threat_data: Dictionary containing threat information
            
        Returns:
            bool: True if alerts were processed successfully
        """
        try:
            # Map severity
            severity_str = threat_data.get('severity', 'medium')
            severity_level = severity_mapper.map_severity(severity_str, 'threat')
            
            # Update threat data with unified severity
            threat_data['severity_level'] = severity_level
            threat_data['severity'] = severity_mapper.get_severity_string(severity_level)
            
            # Check if threat meets alerting criteria
            if not self._should_alert(threat_data):
                self.logger.debug(f"Threat {threat_data.get('threat_type')} does not meet alerting criteria")
                return True
            
            # Check for deduplication
            if self._is_duplicate_alert(threat_data):
                self.alert_stats['alerts_suppressed'] += 1
                self.logger.info(f"Suppressed duplicate alert for {threat_data.get('threat_type')}")
                return True
            
            # Add to alert queue
            alert = {
                'type': 'threat',
                'data': threat_data,
                'timestamp': datetime.utcnow(),
                'severity_level': severity_level,
                'actions': self._get_actions_for_threat(threat_data)
            }
            
            with self.processing_lock:
                self.alert_queue.append(alert)
                self.alert_stats['total_alerts'] += 1
                self.alert_stats['by_severity'][severity_level.name.lower()] += 1
                self.alert_stats['by_type'][threat_data.get('threat_type', 'unknown')] += 1
            
            # Process high-priority alerts immediately
            if severity_level.value >= SeverityLevel.HIGH.value:
                self._process_alert_immediately(alert)
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error processing threat alert: {e}")
            return False
    
    def process_system_alert(self, title: str, message: str, severity: str = 'info') -> bool:
        """
        Process a system alert
        
        Args:
            title: Alert title
            message: Alert message
            severity: Alert severity
            
        Returns:
            bool: True if alert was processed successfully
        """
        try:
            # Map severity
            severity_level = severity_mapper.map_severity(severity, 'generic')
            
            # Create alert data
            alert_data = {
                'title': title,
                'message': message,
                'severity': severity_mapper.get_severity_string(severity_level),
                'severity_level': severity_level,
                'timestamp': datetime.utcnow(),
                'type': 'system'
            }
            
            # Check if should alert
            if not severity_mapper.should_alert(severity_level, SeverityLevel.LOW):
                return True
            
            # Add to queue
            alert = {
                'type': 'system',
                'data': alert_data,
                'timestamp': datetime.utcnow(),
                'severity_level': severity_level,
                'actions': ['discord', 'log']
            }
            
            with self.processing_lock:
                self.alert_queue.append(alert)
                self.alert_stats['total_alerts'] += 1
                self.alert_stats['by_severity'][severity_level.name.lower()] += 1
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error processing system alert: {e}")
            return False
    
    def _should_alert(self, threat_data: Dict) -> bool:
        """Check if threat should trigger an alert"""
        severity_level = threat_data.get('severity_level', SeverityLevel.INFORMATIONAL)
        
        # Check severity threshold
        if severity_level.value < SeverityLevel.MEDIUM.value:
            return False
        
        # Check rate limiting
        threat_type = threat_data.get('threat_type', 'unknown')
        if self._is_rate_limited(threat_type):
            return False
        
        # Check if matching any alert rules
        for rule in self.alert_rules:
            if not rule.enabled:
                continue
                
            if self._matches_rule(threat_data, rule):
                return True
        
        return False
    
    def _is_duplicate_alert(self, threat_data: Dict) -> bool:
        """Check if alert is a duplicate within the cooldown period"""
        # Create alert signature
        signature = f"{threat_data.get('threat_type')}:{threat_data.get('source_ip')}:{threat_data.get('target')}"
        
        # Check cache
        if signature in self.alert_cache:
            last_alert_time = self.alert_cache[signature]
            if datetime.utcnow() - last_alert_time < timedelta(minutes=5):
                return True
        
        # Update cache
        self.alert_cache[signature] = datetime.utcnow()
        
        # Clean old entries
        self._cleanup_alert_cache()
        
        return False
    
    def _is_rate_limited(self, identifier: str) -> bool:
        """Check if identifier is rate limited"""
        now = datetime.utcnow()
        
        # Clean old entries
        self.rate_limits[identifier] = [
            timestamp for timestamp in self.rate_limits[identifier]
            if now - timestamp < timedelta(minutes=10)
        ]
        
        # Check rate limit (max 5 alerts per 10 minutes)
        if len(self.rate_limits[identifier]) >= 5:
            return True
        
        # Add current timestamp
        self.rate_limits[identifier].append(now)
        return False
    
    def _matches_rule(self, threat_data: Dict, rule: AlertingRule) -> bool:
        """Check if threat matches an alerting rule"""
        # Check severity
        severity_level = threat_data.get('severity_level', SeverityLevel.INFORMATIONAL)
        if severity_level.value < rule.severity_threshold.value:
            return False
        
        # Check cooldown
        if rule.last_triggered:
            cooldown_delta = timedelta(minutes=rule.cooldown_minutes)
            if datetime.utcnow() - rule.last_triggered < cooldown_delta:
                return False
        
        # Check conditions
        conditions = rule.conditions
        
        if 'severity' in conditions:
            if severity_level not in conditions['severity']:
                return False
        
        if 'threat_types' in conditions:
            threat_type = threat_data.get('threat_type', '')
            if threat_type not in conditions['threat_types']:
                return False
        
        return True
    
    def _get_actions_for_threat(self, threat_data: Dict) -> List[str]:
        """Get actions to perform for a threat"""
        actions = set()
        
        # Check all rules
        for rule in self.alert_rules:
            if not rule.enabled:
                continue
                
            if self._matches_rule(threat_data, rule):
                actions.update(rule.actions)
                rule.last_triggered = datetime.utcnow()
        
        # Default actions based on severity
        severity_level = threat_data.get('severity_level', SeverityLevel.INFORMATIONAL)
        if severity_level.value >= SeverityLevel.HIGH.value:
            actions.add('discord')
        elif severity_level.value >= SeverityLevel.MEDIUM.value:
            actions.add('discord_batch')
        
        actions.add('log')  # Always log
        
        return list(actions)
    
    def _process_alert_immediately(self, alert: Dict):
        """Process high-priority alert immediately"""
        try:
            self._execute_alert_actions(alert)
        except Exception as e:
            self.logger.error(f"Error processing immediate alert: {e}")
    
    def _execute_alert_actions(self, alert: Dict):
        """Execute actions for an alert"""
        actions = alert.get('actions', [])
        alert_data = alert['data']
        
        for action in actions:
            try:
                if action == 'discord':
                    if alert['type'] == 'threat':
                        success = self.discord_notifier.send_threat_alert(alert_data)
                    else:  # system alert
                        success = self.discord_notifier.send_system_alert(
                            alert_data['title'],
                            alert_data['message'],
                            alert_data['severity']
                        )
                    
                    if success:
                        self.alert_stats['alerts_sent'] += 1
                        self._save_discord_alert(alert_data)
                    else:
                        self.alert_stats['alerts_failed'] += 1
                
                elif action == 'log':
                    self.logger.info(f"Alert: {alert_data}")
                
            except Exception as e:
                self.logger.error(f"Error executing action {action}: {e}")
                self.alert_stats['alerts_failed'] += 1
    
    def _save_discord_alert(self, alert_data: Dict):
        """Save Discord alert to database"""
        try:
            # Import models lazily to avoid circular imports
            from models import db, DiscordAlert
            
            discord_alert = DiscordAlert(
                webhook_url=self.discord_notifier.webhook_url,
                message=json.dumps(alert_data),
                status='sent'
            )
            db.session.add(discord_alert)
            db.session.commit()
        except Exception as e:
            self.logger.error(f"Error saving Discord alert: {e}")
    
    def _start_background_processor(self):
        """Start background thread for processing alerts"""
        def processor():
            while True:
                try:
                    self._process_alert_batch()
                    time.sleep(10)  # Process every 10 seconds
                except Exception as e:
                    self.logger.error(f"Error in background processor: {e}")
                    time.sleep(30)  # Wait longer on error
        
        thread = threading.Thread(target=processor, daemon=True)
        thread.start()
        self.logger.info("Started background alert processor")
    
    def _process_alert_batch(self):
        """Process alerts in batches"""
        if not self.alert_queue:
            return
        
        # Check if batch timeout reached
        time_since_last_batch = datetime.utcnow() - self.last_batch_time
        if time_since_last_batch.total_seconds() < self.batch_timeout and len(self.alert_queue) < self.batch_size:
            return
        
        # Process batch
        with self.processing_lock:
            batch = self.alert_queue[:self.batch_size]
            self.alert_queue = self.alert_queue[self.batch_size:]
        
        if not batch:
            return
        
        try:
            # Group by type and severity
            threat_alerts = [alert for alert in batch if alert['type'] == 'threat']
            system_alerts = [alert for alert in batch if alert['type'] == 'system']
            
            # Process threat alerts
            if threat_alerts:
                self._process_threat_batch(threat_alerts)
            
            # Process system alerts
            if system_alerts:
                self._process_system_batch(system_alerts)
            
            self.last_batch_time = datetime.utcnow()
            
        except Exception as e:
            self.logger.error(f"Error processing alert batch: {e}")
    
    def _process_threat_batch(self, threat_alerts: List[Dict]):
        """Process a batch of threat alerts"""
        # Group by actions
        discord_batch = [alert for alert in threat_alerts if 'discord_batch' in alert['actions']]
        individual_alerts = [alert for alert in threat_alerts if 'discord' in alert['actions']]
        
        # Send individual alerts
        for alert in individual_alerts:
            self._execute_alert_actions(alert)
        
        # Send batch alerts
        if discord_batch:
            threat_data_list = [alert['data'] for alert in discord_batch]
            success = self.discord_notifier.send_batch_alerts(threat_data_list)
            
            if success:
                self.alert_stats['alerts_sent'] += len(discord_batch)
                for alert in discord_batch:
                    self._save_discord_alert(alert['data'])
            else:
                self.alert_stats['alerts_failed'] += len(discord_batch)
    
    def _process_system_batch(self, system_alerts: List[Dict]):
        """Process a batch of system alerts"""
        for alert in system_alerts:
            self._execute_alert_actions(alert)
    
    def _cleanup_alert_cache(self):
        """Clean up old entries from alert cache"""
        cutoff_time = datetime.utcnow() - timedelta(hours=1)
        
        expired_keys = [
            key for key, timestamp in self.alert_cache.items()
            if timestamp < cutoff_time
        ]
        
        for key in expired_keys:
            del self.alert_cache[key]
    
    def get_alert_stats(self) -> Dict:
        """Get current alerting statistics"""
        return {
            **self.alert_stats,
            'queue_size': len(self.alert_queue),
            'cache_size': len(self.alert_cache),
            'active_rules': len([rule for rule in self.alert_rules if rule.enabled])
        }
    
    def add_alert_rule(self, rule: AlertingRule):
        """Add a new alerting rule"""
        self.alert_rules.append(rule)
        self.logger.info(f"Added alerting rule: {rule.name}")
    
    def remove_alert_rule(self, rule_name: str):
        """Remove an alerting rule"""
        self.alert_rules = [rule for rule in self.alert_rules if rule.name != rule_name]
        self.logger.info(f"Removed alerting rule: {rule_name}")
    
    def test_alerting(self) -> bool:
        """Test the alerting system"""
        try:
            # Test system alert
            self.process_system_alert(
                "Alerting Framework Test",
                "This is a test alert from the alerting framework",
                "info"
            )
            
            # Test threat alert
            test_threat = {
                'threat_type': 'test_threat',
                'severity': 'high',
                'source_ip': '127.0.0.1',
                'target': 'test_target',
                'description': 'Test threat for alerting framework',
                'timestamp': datetime.utcnow(),
                'log_entries': []
            }
            
            self.process_threat(test_threat)
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error testing alerting framework: {e}")
            return False


# Global instance
alerting_framework = AlertingFramework()