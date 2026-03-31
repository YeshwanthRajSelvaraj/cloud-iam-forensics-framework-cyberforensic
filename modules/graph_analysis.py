import networkx as nx
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import os
from config import GRAPH_OUTPUT

def build_iam_graph(df):
    G = nx.DiGraph()
    
    for index, row in df.iterrows():
        user = row['user_identity']
        role = row['role_assumed']
        action = row['action']
        resource = row['resource']
        
        # Nodes
        G.add_node(user, type='User', color='lightblue')
        G.add_node(role, type='Role', color='lightgreen')
        G.add_node(resource, type='Resource', color='lightcoral')
        
        # Edges
        G.add_edge(user, role, label=f"assumes ({action})")
        G.add_edge(role, resource, label="accesses")
        
    paths = []
    if '*' in G.nodes():
        for user in [n for n, d in G.nodes(data=True) if d.get('type') == 'User']:
            if nx.has_path(G, user, '*'):
                paths.append(f"Escalation path found: {user} can access '*'")
                
    plt.figure(figsize=(10, 8))
    pos = nx.spring_layout(G)
    
    colors = [G.nodes[n].get('color', 'white') for n in G.nodes()]
    nx.draw(G, pos, with_labels=True, node_color=colors, node_size=2000, font_weight='bold', edge_color='gray')
    
    edge_labels = nx.get_edge_attributes(G, 'label')
    nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels)
    
    plt.title('IAM Relationship Graph')
    
    os.makedirs(os.path.dirname(GRAPH_OUTPUT), exist_ok=True)
    plt.savefig(GRAPH_OUTPUT)
    plt.close()
    
    degree_dict = dict(G.degree(G.nodes()))
    central_nodes = sorted(degree_dict.items(), key=lambda item: item[1], reverse=True)[:3]
    
    return {
        "escalation_paths": paths,
        "central_nodes": central_nodes
    }
