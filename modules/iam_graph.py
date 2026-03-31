import networkx as nx
import plotly.graph_objects as go
import os

def generate_iam_graph(df):
    G = nx.DiGraph()
    for index, row in df.iterrows():
        user = row.get('user_identity', 'UnknownUser')
        role = row.get('role_assumed', 'UnknownRole')
        action = row.get('action', 'UnknownAction')
        resource = row.get('resource', '* (All)')
        
        G.add_node(user, type='User')
        G.add_node(role, type='Role')
        G.add_node(resource, type='Resource')
        
        G.add_edge(user, role, label=f"assumes ({action})")
        G.add_edge(role, resource, label="accesses")
        
    pos = nx.spring_layout(G)
    
    edge_x = []
    edge_y = []
    for edge in G.edges():
        x0, y0 = pos[edge[0]]
        x1, y1 = pos[edge[1]]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    edge_trace = go.Scatter(
        x=edge_x, y=edge_y,
        line=dict(width=1, color='#888'),
        hoverinfo='none',
        mode='lines')

    node_x = []
    node_y = []
    node_text = []
    node_color = []
    node_size = []
    
    degree_dict = dict(G.degree(G.nodes()))
    
    for node in G.nodes():
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_type = G.nodes[node].get('type', 'Unknown')
        
        deg = degree_dict[node]
        node_size.append(15 + deg * 5) # Highlight high-degree nodes
        
        if node_type == 'User':
            color = '#ff4b4b' if deg >= 3 else '#60a5fa' # High degree user is risky
        elif node_type == 'Role':
            color = '#34d399'
        else:
            color = '#f87171'
            
        node_color.append(color)
        node_text.append(f"{node_type}: {node}<br>Degree: {deg}")

    node_trace = go.Scatter(
        x=node_x, y=node_y,
        mode='markers+text',
        hoverinfo='text',
        text=[n for n in G.nodes()],
        textposition="bottom center",
        hovertext=node_text,
        marker=dict(
            showscale=False,
            color=node_color,
            size=node_size,
            line_width=2,
            line_color='#ffffff'))

    fig = go.Figure(data=[edge_trace, node_trace],
             layout=go.Layout(
                title=dict(
                    text='IAM Relationship Graph (Red = Risky Users)',
                    font=dict(size=16)
                ),
                showlegend=False,
                hovermode='closest',
                margin=dict(b=20,l=5,r=5,t=40),
                plot_bgcolor='rgba(0,0,0,0)',
                paper_bgcolor='rgba(0,0,0,0)',
                font=dict(color='white'),
                xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                yaxis=dict(showgrid=False, zeroline=False, showticklabels=False))
                )
    
    os.makedirs('outputs/visualizations', exist_ok=True)
    fig.write_html('outputs/visualizations/iam_graph.html')
    
    return fig.to_html(full_html=False, include_plotlyjs='cdn')
