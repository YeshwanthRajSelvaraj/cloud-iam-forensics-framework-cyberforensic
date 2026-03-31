def calculate_risk(anomalies, violations, threats):
    score = 0
    score += len(anomalies) * 2
    
    high_violations = sum(1 for v in violations if v['severity'] == 'HIGH')
    low_violations = sum(1 for v in violations if v['severity'] == 'LOW')
    score += high_violations * 5 + low_violations * 1
    
    score += len(threats) * 4
    
    if score >= 20:
        level = "HIGH"
    elif score >= 10:
        level = "MEDIUM"
    else:
        level = "LOW"
        
    return {
        "numeric_score": score,
        "risk_level": level,
        "contributing_factors": {
            "anomaly_count": len(anomalies),
            "violation_count": len(violations),
            "threat_count": len(threats)
        }
    }
