import requests
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
import os
from severity_mapper import severity_mapper, SeverityLevel

class DiscordNotifier:
    """Discord webhook notifier for security alerts"""
    
    def __init__(self, webhook_url: Optional[str] = None):
        self.webhook_url = webhook_url or os.getenv(
            'DISCORD_WEBHOOK_URL', 
            os.getenv('DISCORD_WEBHOOK_URL', '')
        )
        self.max_retries = 3
        self.timeout = 10
        self.min_alert_severity = SeverityLevel.MEDIUM  # Only alert on medium+ severity
        self.logger = logging.getLogger(__name__)
        
        # Rate limiting
        self.last_alert_time = {}
        self.alert_cooldown = 300  # 5 minutes cooldown
    
    def send_threat_alert(self, threat: Dict) -> bool:
        """Send threat detection alert to Discord"""
        try:
            embed = self._create_threat_embed(threat)
            payload = {
                "embeds": [embed]
            }
            
            return self._send_webhook(payload)
        except Exception as e:
            logging.error(f"Failed to send threat alert: {e}")
            return False
    
    def send_system_alert(self, title: str, message: str, severity: str = "info") -> bool:
        """Send system alert to Discord"""
        try:
            embed = self._create_system_embed(title, message, severity)
            payload = {
                "embeds": [embed]
            }
            
            return self._send_webhook(payload)
        except Exception as e:
            logging.error(f"Failed to send system alert: {e}")
            return False
    
    def send_batch_alerts(self, threats: List[Dict]) -> bool:
        """Send multiple threats in a single message"""
        if not threats:
            return True
        
        try:
            embeds = []
            for threat in threats[:10]:  # Discord limit of 10 embeds
                embeds.append(self._create_threat_embed(threat))
            
            payload = {
                "embeds": embeds
            }
            
            return self._send_webhook(payload)
        except Exception as e:
            logging.error(f"Failed to send batch alerts: {e}")
            return False
    
    def _create_threat_embed(self, threat: Dict) -> Dict:
        """Create Discord embed for threat alert"""
        # Map severity using unified system
        severity_str = threat.get('severity', 'medium')
        severity_level = severity_mapper.map_severity(severity_str, 'threat')
        
        # Get color from severity mapper
        color_hex = severity_mapper.get_severity_color(severity_level)
        color = int(color_hex.replace('#', ''), 16)
        
        # Format severity with emoji
        severity_display = severity_mapper.format_severity_for_discord(severity_level)
        
        # Create embed
        embed = {
            "title": f"🚨 {threat.get('threat_type', 'Security Alert')}",
            "description": threat.get('description', 'No description available'),
            "color": color,
            "timestamp": threat.get('timestamp', datetime.utcnow()).isoformat(),
            "fields": []
        }
        
        # Add fields
        if threat.get('source_ip'):
            embed["fields"].append({
                "name": "Source IP",
                "value": threat['source_ip'],
                "inline": True
            })
        
        if threat.get('target'):
            embed["fields"].append({
                "name": "Target",
                "value": threat['target'],
                "inline": True
            })
        
        embed["fields"].append({
            "name": "Severity",
            "value": severity_display,
            "inline": True
        })
        
        # Add log entries if available
        log_entries = threat.get('log_entries', [])
        if log_entries:
            log_sample = log_entries[0].get('raw_log', '')
            if len(log_sample) > 1000:
                log_sample = log_sample[:1000] + '...'
            
            embed["fields"].append({
                "name": "Sample Log Entry",
                "value": f"```{log_sample}```",
                "inline": False
            })
        
        # Add footer
        embed["footer"] = {
            "text": f"Log Analyzer • {len(log_entries)} related entries"
        }
        
        return embed
    
    def _create_system_embed(self, title: str, message: str, severity: str) -> Dict:
        """Create Discord embed for system alert"""
        color_map = {
            'info': 0x3498db,
            'warning': 0xf39c12,
            'error': 0xe74c3c,
            'success': 0x2ecc71
        }
        
        color = color_map.get(severity, 0x3498db)
        
        embed = {
            "title": f"🔔 {title}",
            "description": message,
            "color": color,
            "timestamp": datetime.utcnow().isoformat(),
            "footer": {
                "text": "Log Analyzer System"
            }
        }
        
        return embed
    
    def _send_webhook(self, payload: Dict) -> bool:
        """Send webhook to Discord"""
        headers = {
            'Content-Type': 'application/json',
            'User-Agent': 'LogAnalyzer/1.0'
        }
        
        for attempt in range(self.max_retries):
            try:
                response = requests.post(
                    self.webhook_url,
                    json=payload,
                    headers=headers,
                    timeout=self.timeout
                )
                
                if response.status_code == 204:
                    logging.info("Discord webhook sent successfully")
                    return True
                elif response.status_code == 429:
                    # Rate limited, wait and retry
                    retry_after = response.headers.get('Retry-After', 1)
                    logging.warning(f"Discord rate limited, retrying after {retry_after}s")
                    import time
                    time.sleep(float(retry_after))
                    continue
                else:
                    logging.error(f"Discord webhook failed with status {response.status_code}: {response.text}")
                    return False
                    
            except requests.exceptions.RequestException as e:
                logging.error(f"Discord webhook request failed (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries - 1:
                    return False
                import time
                time.sleep(2 ** attempt)  # Exponential backoff
        
        return False
    
    def test_webhook(self) -> bool:
        """Test webhook connection"""
        return self.send_system_alert(
            "Test Alert",
            "This is a test message to verify Discord webhook connectivity.",
            "info"
        )
    
    def format_threat_summary(self, threats: List[Dict]) -> str:
        """Format threat summary for Discord"""
        if not threats:
            return "No threats detected"
        
        summary = f"**Threat Summary ({len(threats)} total)**\n\n"
        
        # Group by severity
        severity_counts = {}
        for threat in threats:
            severity = threat.get('severity', 'unknown')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        for severity, count in sorted(severity_counts.items()):
            emoji = {'low': '🔵', 'medium': '🟠', 'high': '🔴', 'critical': '🟣'}.get(severity, '⚪')
            summary += f"{emoji} {severity.upper()}: {count}\n"
        
        return summary
