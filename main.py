from app import app
from log_monitor import LogMonitor
import threading
import logging

# Initialize log monitor
log_monitor = LogMonitor()

def start_background_monitoring():
    """Start background log monitoring in a separate thread"""
    try:
        log_monitor.start_monitoring()
    except Exception as e:
        logging.error(f"Failed to start log monitoring: {e}")

if __name__ == "__main__":
    # Start background monitoring thread
    monitoring_thread = threading.Thread(target=start_background_monitoring, daemon=True)
    monitoring_thread.start()
    
    # Start Flask app
    app.run(host="0.0.0.0", port=5000, debug=True)
