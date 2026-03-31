def map_to_mitre(df):
    mitre_map = {
        'login_FAILED': ('T1110', 'Brute Force'),
        'assume_role_Admin': ('T1078', 'Valid Accounts (Escalation)'),
        'attach_policy_SUCCESS': ('T1484', 'Domain Policy Modification'),
        'read_db_SUCCESS': ('T1003', 'OS Credential Dumping / Data Collection')
    }
    
    threats = []
    user_failures = {}
    
    for index, row in df.iterrows():
        action = row['action']
        status = row['status']
        user = row['user_identity']
        
        key = f"{action}_{status}"
        if key in mitre_map:
            threats.append({
                "event_id": row['event_id'],
                "user": user,
                "technique": mitre_map[key][0],
                "description": mitre_map[key][1]
            })
            
        if 'Admin' in str(row['role_assumed']):
             threats.append({
                "event_id": row['event_id'],
                "user": user,
                "technique": "T1078",
                "description": "Valid Accounts (Escalation)"
            })
             
        if status == 'FAILED':
            user_failures[user] = user_failures.get(user, 0) + 1
            if user_failures[user] > 3:
                threats.append({
                    "event_id": "MULTIPLE_FAILED",
                    "user": user,
                    "technique": "T1110",
                    "description": "Brute Force Suspected"
                })
                
    unique_threats = []
    seen = set()
    for t in threats:
        item = (t['event_id'], t['user'], t['technique'])
        if item not in seen:
            seen.add(item)
            unique_threats.append(t)
            
    return unique_threats
