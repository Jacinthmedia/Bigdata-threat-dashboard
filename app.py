import dash
from dash import dcc, html, Input, Output
import plotly.graph_objs as go
import pandas as pd
import numpy as np
import random
from datetime import datetime
from collections import deque
import threading
import time

# ==================== THREAT SIMULATOR ====================
class ThreatSimulator:
    def __init__(self):
        self.active_threats = []
        self.threat_templates = [
            {"type": "replay_attack", "severity": "High", "base_probability": 0.08},
            {"type": "schema_poisoning", "severity": "Critical", "base_probability": 0.05},
            {"type": "data_exfiltration", "severity": "Critical", "base_probability": 0.10},
            {"type": "ransomware", "severity": "Critical", "base_probability": 0.02},
            {"type": "auto_scaling_dos", "severity": "High", "base_probability": 0.07},
            {"type": "model_inversion", "severity": "Medium", "base_probability": 0.04},
            {"type": "unauthorized_access", "severity": "Medium", "base_probability": 0.12}
        ]
        self._running = True
    
    def start_simulation(self, update_interval=5):
        def _simulate():
            while self._running:
                self.active_threats = []
                for threat in self.threat_templates:
                    if random.random() < threat["base_probability"]:
                        threat_copy = threat.copy()
                        threat_copy["count"] = random.randint(1, 25)
                        self.active_threats.append(threat_copy)
                if random.random() < 0.15 and self.active_threats:
                    for threat in self.active_threats:
                        threat["count"] = threat.get("count", 1) * random.randint(2, 5)
                time.sleep(update_interval)
        thread = threading.Thread(target=_simulate, daemon=True)
        thread.start()
    
    def stop(self):
        self._running = False
    
    def get_active_threats(self):
        return self.active_threats.copy()

# ==================== RISK ENGINE ====================
class BigDataRiskEngine:
    def __init__(self):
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
                baseline = random.uniform(2, 15)
                risk_score = min(100, risk_score + baseline)
                results.append({
                    "Layer": layer,
                    "6V": v_name,
                    "RiskScore": round(risk_score, 1),
                    "CIA": self._get_cia_for_6v(v_name),
                    "Timestamp": datetime.now()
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

# Initialize components
threat_sim = ThreatSimulator()
threat_sim.start_simulation(update_interval=4)
risk_engine = BigDataRiskEngine()
risk_history = deque(maxlen=30)

# ==================== DASHBOARD APP ====================
app = dash.Dash(__name__, title="Big Data Threat Dashboard")

app.index_string = '''
<!DOCTYPE html>
<html>
    <head>
        {%metas%}
        <title>{%title%}</title>
        {%favicon%}
        {%css%}
        <style>
            body { background-color: #0F172A; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; }
            .dashboard-title { text-align: center; color: #F1F5F9; padding: 20px; background: linear-gradient(135deg, #1E293B 0%, #0F172A 100%); border-radius: 10px; margin-bottom: 20px; }
            .risk-card { background-color: #1E293B; border-radius: 10px; padding: 15px; margin: 10px; color: #F1F5F9; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }
            .critical { border-left: 4px solid #EF4444; }
            .high { border-left: 4px solid #F97316; }
            .medium { border-left: 4px solid #EAB308; }
            .low { border-left: 4px solid #10B981; }
            .kpi-container { display: flex; justify-content: space-between; margin-bottom: 20px; }
            .kpi-item { flex: 1; margin: 0 10px; }
        </style>
    </head>
    <body>
        {%app_entry%}
        <footer>
            {%config%}
            {%scripts%}
            {%renderer%}
        </footer>
    </body>
</html>
'''

def create_radar_chart(risk_df):
    if risk_df.empty:
        return go.Figure()
    v_scores = risk_df.groupby('6V')['RiskScore'].mean().reindex(
        ['Volume', 'Velocity', 'Variety', 'Veracity', 'Value', 'Variability']
    )
    fig = go.Figure(data=go.Scatterpolar(
        r=v_scores.values, theta=v_scores.index, fill='toself',
        marker=dict(color='#EF4444', size=8), line=dict(color='#EF4444', width=2), name='Risk Score'
    ))
    fig.update_layout(
        polar=dict(radialaxis=dict(visible=True, range=[0, 100], color='#94A3B8'),
                   bgcolor='rgba(30,41,59,0.5)', angularaxis=dict(color='#94A3B8')),
        title=dict(text='📡 6Vs Risk Radar', font=dict(color='#F1F5F9')),
        paper_bgcolor='rgba(0,0,0,0)', plot_bgcolor='rgba(0,0,0,0)', font=dict(color='#F1F5F9')
    )
    return fig

def create_sankey(risk_df):
    if risk_df.empty:
        return go.Figure()
    layers = risk_df['Layer'].unique()
    vs = risk_df['6V'].unique()
    cia = ['Confidentiality', 'Integrity', 'Availability']
    all_nodes = list(layers) + list(vs) + cia
    node_indices = {node: i for i, node in enumerate(all_nodes)}
    sources, targets, values = [], [], []
    for _, row in risk_df.iterrows():
        sources.append(node_indices[row['Layer']])
        targets.append(node_indices[row['6V']])
        values.append(row['RiskScore'])
    v_to_cia = {'Value': 'Confidentiality', 'Veracity': 'Confidentiality', 'Variety': 'Integrity', 
                'Velocity': 'Integrity', 'Volume': 'Availability', 'Variability': 'Availability'}
    v_avg = risk_df.groupby('6V')['RiskScore'].mean()
    for v, score in v_avg.items():
        if v in v_to_cia:
            sources.append(node_indices[v])
            targets.append(node_indices[v_to_cia[v]])
            values.append(score)
    fig = go.Figure(data=[go.Sankey(
        node=dict(pad=15, thickness=20, line=dict(color='#0F172A', width=0.5),
                  label=all_nodes, color='#3B82F6'),
        link=dict(source=sources, target=targets, value=values, color='#64748B')
    )])
    fig.update_layout(title=dict(text='🔀 Threat Flow Analysis', font=dict(color='#F1F5F9')),
                      paper_bgcolor='rgba(0,0,0,0)', font=dict(color='#F1F5F9'), height=550)
    return fig

def create_3d_surface(risk_history_list):
    if len(risk_history_list) < 2:
        return go.Figure()
    layers = ['Ingestion', 'Storage', 'Processing', 'Analysis', 'Serving']
    time_points = list(range(len(risk_history_list)))
    z_data = []
    for layer in layers:
        layer_scores = []
        for hist_df in risk_history_list:
            if not hist_df.empty:
                score = hist_df[hist_df['Layer'] == layer]['RiskScore'].mean()
                layer_scores.append(score if not pd.isna(score) else 0)
            else:
                layer_scores.append(0)
        z_data.append(layer_scores)
    fig = go.Figure(data=[go.Surface(z=z_data, x=time_points, y=layers, colorscale='RdYlGn_r', colorbar_title='Risk')])
    fig.update_layout(title=dict(text='📈 Risk Evolution (3D Surface)', font=dict(color='#F1F5F9')),
                      scene=dict(xaxis_title='Time', yaxis_title='Layer', zaxis_title='Risk Score', bgcolor='#1E293B'),
                      paper_bgcolor='rgba(0,0,0,0)', height=550)
    return fig

def create_heatmap(risk_df):
    if risk_df.empty:
        return go.Figure()
    pivot = risk_df.pivot_table(index='Layer', columns='6V', values='RiskScore', fill_value=0)
    pivot = pivot.reindex(columns=['Volume', 'Velocity', 'Variety', 'Veracity', 'Value', 'Variability'])
    fig = go.Figure(data=go.Heatmap(z=pivot.values, x=pivot.columns, y=pivot.index,
                                     colorscale='RdYlGn_r', text=pivot.values.round(1),
                                     texttemplate='%{text}', textfont={'size': 10}))
    fig.update_layout(title=dict(text='🔥 Risk Heatmap', font=dict(color='#F1F5F9')),
                      xaxis_title='6V', yaxis_title='Layer', paper_bgcolor='rgba(0,0,0,0)', font=dict(color='#F1F5F9'))
    return fig

def create_recommendations_table(recommendations):
    if not recommendations:
        return html.Div("No recommendations available", className="risk-card")
    rows = []
    for rec in recommendations:
        risk_class = "critical" if rec['risk_score'] > 70 else "high" if rec['risk_score'] > 50 else "medium"
        rows.append(html.Div([
            html.Div(f"P{rec['priority']}", style={'fontWeight': 'bold', 'color': '#EF4444', 'width': '10%'}),
            html.Div(f"{rec['layer']} / {rec['6v']}", style={'width': '20%'}),
            html.Div(f"{rec['risk_score']:.0f}", style={'width': '10%'}),
            html.Div(rec['recommendation'], style={'width': '60%'})
        ], className=f"risk-card {risk_class}", style={'display': 'flex', 'margin': '5px 0'}))
    return html.Div([html.H4("📋 Prioritized Security Recommendations", style={'color': '#F1F5F9'})] + rows)

# Layout
app.layout = html.Div([
    html.Div([
        html.H1("🎯 Big Data Threat Modelling & Risk Assessment Dashboard", className="dashboard-title"),
        html.H3("6Vs Framework | CIA Triad | Real-time Risk Scoring", style={'textAlign': 'center', 'color': '#94A3B8'})
    ]),
    
    html.Div([
        html.Div(id='overall-risk', className="risk-card kpi-item"),
        html.Div(id='active-threats', className="risk-card kpi-item"),
        html.Div(id='top-cia', className="risk-card kpi-item")
    ], className="kpi-container"),
    
    dcc.Tabs(id='viz-tabs', value='tab-1', children=[
        dcc.Tab(label='📡 Radar & Sankey', value='tab-1'),
        dcc.Tab(label='🌊 3D Surface & Heatmap', value='tab-2'),
        dcc.Tab(label='📋 Recommendations', value='tab-3')
    ], style={'marginTop': '20px'}),
    
    html.Div(id='tab-content'),
    dcc.Interval(id='interval-update', interval=4000, n_intervals=0)
])

@app.callback(
    [Output('overall-risk', 'children'),
     Output('active-threats', 'children'),
     Output('top-cia', 'children'),
     Output('tab-content', 'children')],
    [Input('viz-tabs', 'value'),
     Input('interval-update', 'n_intervals')]
)
def update_dashboard(tab_name, n):
    active_threats = threat_sim.get_active_threats()
    risk_df = risk_engine.calculate_risk(active_threats)
    risk_history.append(risk_df)
    recommendations = risk_engine.get_prioritized_recommendations(risk_df)
    
    overall = risk_df['RiskScore'].mean()
    if overall > 70:
        risk_level = "🔴 CRITICAL"
    elif overall > 40:
        risk_level = "🟠 HIGH"
    elif overall > 20:
        risk_level = "🟡 MEDIUM"
    else:
        risk_level = "🟢 LOW"
    
    overall_card = html.Div([
        html.H4("📊 Overall Risk Score"),
        html.H2(f"{overall:.1f}/100"),
        html.H3(risk_level)
    ])
    
    threat_counts = {}
    for t in active_threats:
        threat_counts[t['type']] = threat_counts.get(t['type'], 0) + 1
    
    threats_text = html.Div([
        html.H4("⚠️ Active Threats"),
        html.Ul([html.Li(f"{k.replace('_', ' ').title()}: {v}") for k, v in threat_counts.items()]) if threat_counts else html.P("No active threats detected")
    ])
    
    cia_scores = risk_df.groupby('CIA')['RiskScore'].mean()
    cia_text = html.Div([
        html.H4("🎯 CIA Triad Impact"),
        html.P(f"🔒 Confidentiality: {cia_scores.get('Confidentiality', 0):.0f}"),
        html.P(f"📝 Integrity: {cia_scores.get('Integrity', 0):.0f}"),
        html.P(f"🟢 Availability: {cia_scores.get('Availability', 0):.0f}")
    ])
    
    if tab_name == 'tab-1':
        tab_content = html.Div([
            html.Div([dcc.Graph(figure=create_radar_chart(risk_df))], style={'width': '48%', 'display': 'inline-block'}),
            html.Div([dcc.Graph(figure=create_sankey(risk_df))], style={'width': '48%', 'display': 'inline-block'})
        ])
    elif tab_name == 'tab-2':
        tab_content = html.Div([
            dcc.Graph(figure=create_3d_surface(list(risk_history))),
            dcc.Graph(figure=create_heatmap(risk_df))
        ])
    else:
        tab_content = create_recommendations_table(recommendations)
    
    return overall_card, threats_text, cia_text, tab_content

if __name__ == '__main__':
    try:
        print("=" * 60)
        print("🚀 BIG DATA THREAT DASHBOARD STARTING...")
        print("📊 Open your browser to: http://127.0.0.1:8050")
        print("=" * 60)
        app.run(debug=True, host='127.0.0.1', port=8050)
    except KeyboardInterrupt:
        threat_sim.stop()
        print("\n👋 Dashboard stopped.")