import plotly.graph_objects as go
import pandas as pd
import os

def generate_alert_heatmap(df):
    plot_df = df.copy()
    if 'timestamp' not in plot_df.columns:
        return "<p>No timestamp data available for heatmap.</p>"

    # Convert to datetime and extract hour & date
    plot_df['timestamp'] = pd.to_datetime(plot_df['timestamp'], errors='coerce')
    plot_df = plot_df.dropna(subset=['timestamp']).copy()
    if plot_df.empty:
        return "<p>No valid timestamp data available for heatmap.</p>"

    # Use nullable integer hour so later formatting is deterministic.
    plot_df['hour'] = plot_df['timestamp'].dt.hour.astype('Int64')
    plot_df['date'] = plot_df['timestamp'].dt.date
    
    # Filter for suspicious events based on some simple logic for mock heatmap
    def is_suspicious(row):
        action = str(row.get('action', '')).lower()
        if 'fail' in action or 'deny' in action or 'unauthorized' in action:
            return True
        return False
        
    suspicious_df = plot_df[plot_df.apply(is_suspicious, axis=1)]
    
    # In case there are not enough rows, fallback to entire df
    if suspicious_df.empty:
        suspicious_df = plot_df

    # Group by date and hour to get counts
    suspicious_df = suspicious_df.dropna(subset=['hour']).copy()
    heatmap_data = suspicious_df.groupby(['date', 'hour']).size().reset_index(name='count')
    
    # Create pivot table
    pivot_df = heatmap_data.pivot(index='hour', columns='date', values='count').fillna(0)
    
    # Ensure all 24 hours are present
    for h in range(24):
        if h not in pivot_df.index:
            pivot_df.loc[h] = 0
            
    pivot_df = pivot_df.sort_index()
    
    dates = [str(d) for d in pivot_df.columns]
    # Index values can become floats after pivot/reindex; cast safely before formatting.
    hours = [f"{int(float(h)):02d}:00" for h in pivot_df.index]
    
    fig = go.Figure(data=go.Heatmap(
        z=pivot_df.values,
        x=dates,
        y=hours,
        colorscale='Viridis',
        hoverongaps=False))
        
    fig.update_layout(
        title='Suspicious Event Heatmap (Hour vs Date)',
        xaxis_nticks=len(dates) if dates else 1,
        yaxis_nticks=24,
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font=dict(color='white')
    )
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/alert_heatmap.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
