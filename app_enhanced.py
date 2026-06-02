import dash
from dash import dcc, html, Input, Output
import plotly.graph_objs as go
import plotly.express as px
import pandas as pd
import numpy as np
from datetime import datetime
from collections import deque
import random

from risk_engine import BigDataRiskEngine
from threat_simulator import ThreatSimulator

# Initialize components
threat_sim = ThreatSimulator()
threat_sim.start_simulation(update_interval=4)
risk_engine = BigDataRiskEngine()
risk_history = deque(maxlen=30)

app = dash.Dash(__name__, title="Big Data Threat Dashboard | 6Vs Framework")

# Load custom CSS
app.index_string = '''
<!DOCTYPE html>
<html>
    <head>
        {%metas%}
        <title>{%title%}</title>
        {%favicon%}
        {%css%}
        <link rel="stylesheet" href="/static/custom.css">
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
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
        marker=dict(color='#667eea', size=8), line=dict(color='#667eea', width=2)
    ))
    fig.update_layout(
        polar=dict(radialaxis=dict(visible=True, range=[0, 100])),
        title="📡 6Vs Risk Radar",
        paper_bgcolor='rgba(0,0,0,0)',
        plot_bgcolor='rgba(0,0,0,0)'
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
    
    v_to_cia = {'Value': 'Confidentiality', 'Veracity': 'Confidentiality',
                'Variety': 'Integrity', 'Velocity': 'Integrity',
                'Volume': 'Availability', 'Variability': 'Availability'}
    v_avg = risk_df.groupby('6V')['RiskScore'].mean()
    for v, score in v_avg.items():
        if v in v_to_cia:
            sources.append(node_indices[v])
            targets.append(node_indices[v_to_cia[v]])
            values.append(score)
    
    fig = go.Figure(data=[go.Sankey(
        node=dict(pad=15, thickness=20, label=all_nodes),
        link=dict(source=sources, target=targets, value=values)
    )])
    fig.update_layout(title="🔀 Threat Flow Analysis", height=550)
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
    
    fig = go.Figure(data=[go.Surface(z=z_data, x=time_points, y=layers, colorscale='Viridis')])
    fig.update_layout(title="📈 Risk Evolution (3D)", height=550)
    return fig

def create_heatmap(risk_df):
    if risk_df.empty:
        return go.Figure()
    pivot = risk_df.pivot_table(index='Layer', columns='6V', values='RiskScore', fill_value=0)
    pivot = pivot.reindex(columns=['Volume', 'Velocity', 'Variety', 'Veracity', 'Value', 'Variability'])
    fig = go.Figure(data=go.Heatmap(z=pivot.values, x=pivot.columns, y=pivot.index,
                                     colorscale='RdYlGn_r', text=pivot.values.round(1),
                                     texttemplate='%{text}'))
    fig.update_layout(title="🔥 Risk Heatmap", xaxis_title="6V", yaxis_title="Layer")
    return fig

def create_recommendations_table(recommendations):
    if not recommendations:
        return html.Div("No recommendations")
    
    rows = []
    for rec in recommendations:
        rows.append(html.Tr([
            html.Td(f"P{rec['priority']}", style={'fontWeight': 'bold'}),
            html.Td(f"{rec['layer']} / {rec['6v']}"),
            html.Td(f"{rec['risk_score']:.0f}"),
            html.Td(rec['recommendation'])
        ]))
    
    return html.Table([
        html.Thead(html.Tr([html.Th("Priority"), html.Th("Layer/6V"), html.Th("Risk"), html.Th("Recommendation")])),
        html.Tbody(rows)
    ], style={'width': '100%', 'borderCollapse': 'collapse'})

# Layout
app.layout = html.Div([
    html.Div([
        html.H1("🎯 Big Data Threat Modelling & Risk Assessment Dashboard", className="dashboard-title"),
        html.P("6Vs Framework | CIA Triad | Real-time Risk Scoring")
    ], className="header"),
    
    html.Div([
        html.Div(id='overall-risk', className="kpi-card"),
        html.Div(id='active-threats', className="kpi-card"),
        html.Div(id='cia-impact', className="kpi-card"),
    ], className="kpi-container"),
    
    dcc.Tabs(id='tabs', value='tab1', children=[
        dcc.Tab(label='Radar & Sankey', value='tab1'),
        dcc.Tab(label='3D & Heatmap', value='tab2'),
        dcc.Tab(label='Recommendations', value='tab3'),
    ]),
    
    html.Div(id='tab-content'),
    dcc.Interval(id='interval', interval=4000)
])

@app.callback(
    [Output('overall-risk', 'children'),
     Output('active-threats', 'children'),
     Output('cia-impact', 'children'),
     Output('tab-content', 'children')],
    [Input('tabs', 'value'),
     Input('interval', 'n_intervals')]
)
def update_dashboard(tab, n):
    threats = threat_sim.get_active_threats()
    risk_df = risk_engine.calculate_risk(threats)
    risk_history.append(risk_df)
    recommendations = risk_engine.get_prioritized_recommendations(risk_df)
    
    overall = risk_df['RiskScore'].mean()
    cia_scores = risk_df.groupby('CIA')['RiskScore'].mean()
    
    overall_card = html.Div([
        html.H3("Overall Risk"),
        html.H1(f"{overall:.1f}/100"),
        html.P("Current Security Posture")
    ])
    
    threats_card = html.Div([
        html.H3("Active Threats"),
        html.H1(str(len(threats))),
        html.P("Detected in real-time")
    ])
    
    cia_card = html.Div([
        html.H3("CIA Impact"),
        html.P(f"C: {cia_scores.get('Confidentiality', 0):.0f}"),
        html.P(f"I: {cia_scores.get('Integrity', 0):.0f}"),
        html.P(f"A: {cia_scores.get('Availability', 0):.0f}")
    ])
    
    if tab == 'tab1':
        content = html.Div([
            html.Div([dcc.Graph(figure=create_radar_chart(risk_df))], style={'width': '48%', 'display': 'inline-block'}),
            html.Div([dcc.Graph(figure=create_sankey(risk_df))], style={'width': '48%', 'display': 'inline-block'})
        ])
    elif tab == 'tab2':
        content = html.Div([
            dcc.Graph(figure=create_3d_surface(list(risk_history))),
            dcc.Graph(figure=create_heatmap(risk_df))
        ])
    else:
        content = create_recommendations_table(recommendations)
    
    return overall_card, threats_card, cia_card, content

if __name__ == '__main__':
    print("=" * 60)
    print("🚀 BIG DATA THREAT DASHBOARD STARTING...")
    print("📊 Open: http://127.0.0.1:8050")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=8050)