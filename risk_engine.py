import numpy as np
import pandas as pd
from datetime import datetime
import json
import os

class BigDataRiskEngine:
    def __init__(self, data_path="./data"):
        self.data_path = data_path
        self.layer_6v_weights = {
            "Ingestion": {"Velocity": 0.35, "Variety": 0.25, "Veracity": 0.20, 
                         "Volume": 0.10, "Value": 0.05, "Variability": 0.05},
            "Storage": {"Volume": 0.45, "Value": 0.20, "Variability": 0.15, 
                       "Velocity": 0.10, "Variety": 0.05, "Veracity": 0.05},
            "Processing": {"Variety": 0.30, "Velocity": 0.25, "Veracity": 0.20, 
                          "Volume": 0.10, "Value": 0.08, "Variability": 0.07},
            "Analysis": {"Veracity": 0.35, "Value": 0.30, "Variety": 0.15, 
                        "Velocity": 0.10, "Volume": 0.05, "Variability": 0.05},
            "Serving": {"Value": 0.50, "Velocity": 0.20, "Variability": 0.15, 
                       "Volume": 0.05, "Variety": 0.05, "Veracity": 0.05}
        }
        
        self.threat_signatures = {
            "replay_attack": {"layer": "Ingestion", "6v": "Velocity", "cia": "Integrity"},
            "schema_poisoning": {"layer": "Processing", "6v": "Variety", "cia": "Integrity"},
            "data_exfiltration": {"layer": "Serving", "6v": "Value", "cia": "Confidentiality"},
            "ransomware": {"layer": "Storage", "6v": "Volume", "cia": "Availability"},
            "auto_scaling_dos": {"layer": "Processing", "6v": "Variability", "cia": "Availability"},
            "model_inversion": {"layer": "Analysis", "6v": "Veracity", "cia": "Confidentiality"},
            "unauthorized_access": {"layer": "Storage", "6v": "Value", "cia": "Confidentiality"}
        }
        
        self.severity_multiplier = {"Low": 0.3, "Medium": 0.6, "High": 0.8, "Critical": 1.0}
        
        # Ensure data directory exists
        os.makedirs(self.data_path, exist_ok=True)
    
    def calculate_risk(self, active_threats):
        results = []
        for layer in self.layer_6v_weights.keys():
            for v_name, weight in self.layer_6v_weights[layer].items():
                risk_score = 0
                for threat in active_threats:
                    sig = self.threat_signatures.get(threat['type'])
                    if sig and sig['layer'] == layer and sig['6v'] == v_name:
                        severity_factor = self.severity_multiplier.get(threat['severity'], 0.5)
                        count_factor = min(1.0, threat.get('count', 1) / 10)
                        threat_risk = weight * severity_factor * count_factor * 100
                        risk_score = max(risk_score, threat_risk)
                baseline = np.random.uniform(2, 15)
                risk_score = min(100, risk_score + baseline)
                results.append({
                    "Layer": layer,
                    "6V": v_name,
                    "RiskScore": round(risk_score, 1),
                    "CIA": self._get_cia_for_6v(v_name),
                    "Timestamp": datetime.now().isoformat()
                })
        return pd.DataFrame(results)
    
    def _get_cia_for_6v(self, v_name):
        mapping = {"Value": "Confidentiality", "Veracity": "Confidentiality",
                   "Variety": "Integrity", "Velocity": "Integrity",
                   "Volume": "Availability", "Variability": "Availability"}
        return mapping.get(v_name, "Confidentiality")
    
    def get_prioritized_recommendations(self, risk_df):
        top_risks = risk_df.nlargest(5, 'RiskScore')
        recommendations = []
        for idx, (_, row) in enumerate(top_risks.iterrows()):
            recommendations.append({
                "priority": idx + 1,
                "layer": row['Layer'],
                "6v": row['6V'],
                "risk_score": row['RiskScore'],
                "recommendation": self._generate_recommendation(row['Layer'], row['6V'])
            })
        
        # Save to JSON
        self._save_recommendations(recommendations)
        return recommendations
    
    def _generate_recommendation(self, layer, v_name):
        rec_map = {
            ("Ingestion", "Velocity"): "Enable idempotent Kafka producers + message deduplication",
            ("Ingestion", "Variety"): "Implement schema registry with validation",
            ("Storage", "Volume"): "Enable WORM buckets + air-gapped backups",
            ("Storage", "Value"): "Deploy encryption at rest + access auditing",
            ("Processing", "Variety"): "Cryptographically sign Parquet/AVRO files",
            ("Processing", "Velocity"): "Rate limit job submissions + resource quotas",
            ("Analysis", "Veracity"): "Deploy data drift detection + model retraining",
            ("Analysis", "Value"): "Implement differential privacy for query results",
            ("Serving", "Value"): "API gateway with token binding + rate limiting",
            ("Serving", "Velocity"): "Deploy WAF + anomaly detection for API calls"
        }
        return rec_map.get((layer, v_name), "Review security controls for this layer")
    
    def _save_recommendations(self, recommendations):
        filepath = os.path.join(self.data_path, "risk_history.json")
        data = {
            "timestamp": datetime.now().isoformat(),
            "recommendations": recommendations
        }
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
    
    def save_threat_log(self, threats):
        filepath = os.path.join(self.data_path, "threat_logs.csv")
        import csv
        file_exists = os.path.isfile(filepath)
        
        with open(filepath, 'a', newline='') as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(['Timestamp', 'ThreatType', 'Severity', 'Count'])
            for threat in threats:
                writer.writerow([
                    datetime.now().isoformat(),
                    threat['type'],
                    threat['severity'],
                    threat.get('count', 1)
                ])