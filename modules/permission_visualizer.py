import plotly.express as px
import os

def generate_permission_graph(df):
    plot_df = df.copy()
    if 'action' not in plot_df.columns:
        return "<p>No action data available for permission graph.</p>"
        
    action_counts = plot_df['action'].value_counts().reset_index()
    action_counts.columns = ['action', 'count']
    
    # Sort and take top 20 actions to avoid clutter
    action_counts = action_counts.sort_values('count', ascending=True).tail(20)
    
    fig = px.bar(
        action_counts,
        x='count',
        y='action',
        orientation='h',
        title='Permission Action Frequency',
        labels={'count': 'Frequency', 'action': 'API Action'},
        color='count',
        color_continuous_scale='Teal'
    )
    
    fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white'),
        xaxis=dict(showgrid=True, gridcolor='rgba(255,255,255,0.1)'),
        yaxis=dict(showgrid=False)
    )
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/permission_usage.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
