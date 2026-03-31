from sklearn.ensemble import IsolationForest
import pandas as pd

def detect_anomalies(df):
    if df.empty:
        return []

    feature_df = df.copy()
    
    feature_df['status_code'] = feature_df['status'].apply(lambda x: 1 if x == 'SUCCESS' else 0)
    
    action_freq = feature_df.groupby('action').size() / len(feature_df)
    feature_df['action_freq'] = feature_df['action'].map(action_freq)
    
    X = feature_df[['hour', 'status_code', 'action_freq']]
    X = X.fillna(0)
    
    model = IsolationForest(contamination=0.05, random_state=42)
    feature_df['anomaly'] = model.fit_predict(X)
    
    anomalies = feature_df[feature_df['anomaly'] == -1]
    
    anomaly_records = []
    for index, row in anomalies.iterrows():
        anomaly_records.append({
            "event_id": row['event_id'],
            "user": row['user_identity'],
            "action": row['action'],
            "time": str(row['timestamp']),
            "reason": "Unusual access pattern detected based on time/action frequency."
        })
        
    return anomaly_records
