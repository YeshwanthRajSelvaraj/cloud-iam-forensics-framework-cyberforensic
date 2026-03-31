import plotly.express as px
import pandas as pd
import os
import random

def get_mock_location(ip):
    # A simple mock mapping utility
    mock_locations = {
        'US': {'lat': 37.0902, 'lon': -95.7129},
        'CN': {'lat': 35.8617, 'lon': 104.1954},
        'RU': {'lat': 61.5240, 'lon': 105.3188},
        'BR': {'lat': -14.2350, 'lon': -51.9253},
        'IN': {'lat': 20.5937, 'lon': 78.9629},
        'UK': {'lat': 55.3781, 'lon': -3.4360},
        'DE': {'lat': 51.1657, 'lon': 10.4515}
    }
    
    # Simple hash of IP to pick a location consistently
    hash_val = sum(ord(c) for c in str(ip))
    countries = list(mock_locations.keys())
    selected_country = countries[hash_val % len(countries)]
    
    loc = mock_locations[selected_country]
    
    # Add a little noise so dots don't completely overlap
    noise_lat = (random.random() - 0.5) * 5
    noise_lon = (random.random() - 0.5) * 5
    
    return {
        'lat': loc['lat'] + noise_lat,
        'lon': loc['lon'] + noise_lon,
        'country': selected_country
    }

def generate_geo_map(df):
    plot_df = df.copy()
    if 'source_ip' not in plot_df.columns:
        return "<p>No source IP data available for geo mapping.</p>"
        
    ips = plot_df['source_ip'].dropna().unique()
    
    # Generate geographic data
    geo_data = []
    for ip in ips:
        # Check if internal IP
        if str(ip).startswith('10.') or str(ip).startswith('192.168.') or str(ip) == 'None':
            continue
            
        loc = get_mock_location(ip)
        
        # Count connections from this IP
        count = len(plot_df[plot_df['source_ip'] == ip])
        
        geo_data.append({
            'IP': ip,
            'lat': loc['lat'],
            'lon': loc['lon'],
            'country': loc['country'],
            'count': count,
            'logins': count
        })
        
    if not geo_data:
        # Add a dummy row to avoid empty plot
        geo_data.append({'IP': 'N/A', 'lat': 0, 'lon': 0, 'country': 'Unknown', 'count': 0, 'logins': 0})
        
    geo_df = pd.DataFrame(geo_data)

    fig = px.scatter_geo(
        geo_df, 
        lat='lat', 
        lon='lon',
        color='count',
        size='logins',
        hover_name='IP',
        hover_data=['country', 'count'],
        projection='equirectangular',
        title='Login Geo Map'
    )
    
    fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        geo=dict(
            bgcolor='rgba(0,0,0,0)',
            showcoastlines=True, coastlinecolor="rgba(255, 255, 255, 0.4)",
            showland=True, landcolor="rgba(50, 50, 50, 0.4)",
            showocean=True, oceancolor="rgba(10, 10, 20, 0.2)",
            showlakes=True, lakecolor="rgba(10, 10, 20, 0.2)",
            showcountries=True, countrycolor="rgba(255, 255, 255, 0.2)"
        ),
        font=dict(color='white')
    )
    fig.update_traces(marker=dict(line=dict(width=1, color='Silver')))
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/geo_map.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
