import json
import os
from datetime import datetime
from config import REPORTS_DIR

def generate_report(integrity, analysis_results):
    report_id = f"report_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
    
    report_data = {
        "report_id": report_id,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "evidence_integrity": integrity,
        "risk_assessment": analysis_results.get('risk', {}),
        "policy_violations": analysis_results.get('violations', []),
        "anomalies": analysis_results.get('anomalies', []),
        "threats_mitre": analysis_results.get('threats', []),
        "graph_insights": analysis_results.get('graph', {}),
        # New sections (simple features)
        "suspicious_logins": analysis_results.get("suspicious_logins", []),
        "permission_changes": analysis_results.get("permission_changes", []),
        "user_risk": analysis_results.get("user_risk", {}),
        "timeline": analysis_results.get('dataframe_head', [])
    }
    
    json_path = os.path.join(REPORTS_DIR, f"{report_id}.json")
    with open(json_path, 'w') as f:
        json.dump(report_data, f, indent=4)
        
    return json_path, report_data
