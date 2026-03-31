def analyze_policies(df):
    violations = []
    
    for index, row in df.iterrows():
        # Detect wildcard permissions
        if row['resource'] == '*' or row['role_assumed'] == '*':
            violations.append({
                "event_id": row['event_id'],
                "user": row['user_identity'],
                "issue": "Wildcard (*) permission usage detected.",
                "severity": "HIGH"
            })
            
        # Detect Admin access
        if 'Admin' in str(row['role_assumed']) and row['action'] in ['assume_role', 'attach_policy']:
            violations.append({
                "event_id": row['event_id'],
                "user": row['user_identity'],
                "issue": "Admin privileges assumed/assigned.",
                "severity": "HIGH"
            })
            
        # Detect failed logins
        if row['status'] == 'FAILED' and row['action'] == 'login':
            violations.append({
                "event_id": row['event_id'],
                "user": row['user_identity'],
                "issue": "Failed login attempt.",
                "severity": "LOW"
            })

    return violations
