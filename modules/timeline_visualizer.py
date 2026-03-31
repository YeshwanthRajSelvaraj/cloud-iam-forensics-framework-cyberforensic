import plotly.express as px
import pandas as pd
import os

def generate_timeline(df):
    plot_df = df.copy()
    if 'timestamp' in plot_df.columns:
        plot_df['timestamp'] = pd.to_datetime(plot_df['timestamp'])
        plot_df = plot_df.sort_values('timestamp')
        
    if 'event_type' not in plot_df.columns:
        # Infer event type based on action
        def categorize(action):
            action_lower = str(action).lower()
            if 'login' in action_lower or 'signin' in action_lower or 'authenticate' in action_lower:
                if 'fail' in action_lower: return 'Failed Login'
                return 'Login'
            elif 'policy' in action_lower:
                return 'Policy Change'
            elif 'fail' in action_lower or 'deny' in action_lower or 'unauthorized' in action_lower:
                return 'Failed Attempt'
            return 'Other Action'
        
        plot_df['event_category'] = plot_df['action'].apply(categorize)
    else:
        plot_df['event_category'] = plot_df['event_type']

    fig = px.scatter(
        plot_df, 
        x='timestamp', 
        y='event_category', 
        color='event_category',
        hover_data=['user_identity', 'action', 'source_ip'],
        title='Attack Timeline (Events over Time)',
        labels={'timestamp': 'Time', 'event_category': 'Event Type'},
        color_discrete_map={
            'Failed Login': 'red',
            'Failed Attempt': 'orange',
            'Policy Change': 'purple',
            'Login': 'green',
            'Other Action': 'blue'
        }
    )
    
    fig.update_traces(marker=dict(size=12, line=dict(width=2, color='DarkSlateGrey')))
    fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        xaxis=dict(showgrid=True, gridcolor='rgba(255,255,255,0.1)'),
        yaxis=dict(showgrid=True, gridcolor='rgba(255,255,255,0.1)')
    )
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/attack_timeline.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
