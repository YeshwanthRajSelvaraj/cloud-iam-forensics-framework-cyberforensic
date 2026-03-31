from plotly.subplots import make_subplots
import plotly.graph_objects as go
import os

def generate_risk_dashboard(user_risk_data):
    # user_risk_data is expected to be a dict of user -> risk info dict
    users = []
    scores = []
    levels = []
    
    # Check if empty
    if not user_risk_data:
        users = ['No Data']
        scores = [0]
        levels = ['LOW']
    else:
        for user, info in user_risk_data.items():
            users.append(user)
            scores.append(info.get('score', 0))
            levels.append(info.get('level', 'LOW'))
            
    level_counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
    for l in levels:
        if l in level_counts:
            level_counts[l] += 1
            
    fig = make_subplots(rows=1, cols=2, specs=[[{'type':'domain'}, {'type':'xy'}]], subplot_titles=['Risk Levels Distribution', 'User Risk Scores'])
    
    # Pie chart
    fig.add_trace(go.Pie(
        labels=list(level_counts.keys()), 
        values=list(level_counts.values()),
        name='Risk Levels',
        marker=dict(colors=['#34d399', '#fbbf24', '#f87171'])
    ), 1, 1)
    
    # Bar chart
    fig.add_trace(go.Bar(
        x=users, 
        y=scores,
        name='Risk Score',
        marker=dict(color=scores, colorscale='Reds', showscale=True)
    ), 1, 2)
    
    fig.update_layout(
        title_text='User Risk Dashboard',
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        showlegend=False
    )
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/risk_dashboard.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
