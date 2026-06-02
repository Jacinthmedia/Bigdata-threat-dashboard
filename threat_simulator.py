import random
import time
import threading
from datetime import datetime

class ThreatSimulator:
    def __init__(self):
        self.active_threats = []
        self.threat_templates = [
            {"type": "replay_attack", "severity": "High", "base_probability": 0.08, "icon": "🔄"},
            {"type": "schema_poisoning", "severity": "Critical", "base_probability": 0.05, "icon": "💉"},
            {"type": "data_exfiltration", "severity": "Critical", "base_probability": 0.10, "icon": "📤"},
            {"type": "ransomware", "severity": "Critical", "base_probability": 0.02, "icon": "🔒"},
            {"type": "auto_scaling_dos", "severity": "High", "base_probability": 0.07, "icon": "⚡"},
            {"type": "model_inversion", "severity": "Medium", "base_probability": 0.04, "icon": "🎯"},
            {"type": "unauthorized_access", "severity": "Medium", "base_probability": 0.12, "icon": "🚪"}
        ]
        self._running = True
        self._observers = []
    
    def subscribe(self, callback):
        self._observers.append(callback)
    
    def start_simulation(self, update_interval=5):
        def _simulate():
            while self._running:
                self.active_threats = []
                for threat in self.threat_templates:
                    if random.random() < threat["base_probability"]:
                        threat_copy = threat.copy()
                        threat_copy["count"] = random.randint(1, 25)
                        threat_copy["detected_at"] = datetime.now().isoformat()
                        self.active_threats.append(threat_copy)
                
                if random.random() < 0.15 and self.active_threats:
                    for threat in self.active_threats:
                        threat["count"] = threat.get("count", 1) * random.randint(2, 5)
                
                # Notify observers
                for observer in self._observers:
                    observer(self.active_threats)
                
                time.sleep(update_interval)
        
        thread = threading.Thread(target=_simulate, daemon=True)
        thread.start()
    
    def stop(self):
        self._running = False
    
    def get_active_threats(self):
        return self.active_threats.copy()