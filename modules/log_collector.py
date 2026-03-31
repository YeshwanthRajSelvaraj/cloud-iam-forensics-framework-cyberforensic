import pandas as pd
import json
import os
import uuid
import glob
from datetime import datetime, timedelta

def generate_mock_logs(num_events=200):
    pass # No longer generating mock logs, user requested to use real logs

def collect_logs():
    LOGS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'logs')
    all_logs = []
    
    if not os.path.exists(LOGS_DIR):
        print(f"[-] Logs directory not found at {LOGS_DIR}")
        return pd.DataFrame()
        
    def _process_cloudwatch_container(data, logGroup):
        """
        Best-effort parser for CloudWatch Logs subscription exports.
        Supports the expected shape:
          { "logGroup": "...", "logEvents": [ {id,timestamp,message,...}, ... ] }
        """
        if 'logEvents' not in data or not isinstance(data['logEvents'], list):
            return

        for event in data['logEvents']:
            try:
                log_entry = {
                    "event_id": event.get('id', str(uuid.uuid4())),
                    "timestamp": datetime.fromtimestamp(int(event.get('timestamp', 0))/1000).isoformat() + "Z" if 'timestamp' in event and isinstance(event['timestamp'], (int, float, str)) and str(event['timestamp']).isdigit() else datetime.utcnow().isoformat() + "Z",
                    "provider": "AWS" if "CloudTrail" in str(logGroup) else "Apache",
                    "user_identity": "unknown",
                    "action": "unknown",
                    "status": "SUCCESS",
                    "resource": "*",
                    "role_assumed": "None",
                    # Optional enrichment fields (safe for existing pipeline).
                    "policy_name": None,
                    "source_ip": "0.0.0.0",
                    "user_agent": "unknown"
                }

                if 'extractedFields' in event:
                    fields = event['extractedFields']
                    log_entry['user_identity'] = fields.get('user', 'unknown')
                    log_entry['action'] = fields.get('verb', 'unknown')
                    log_entry['source_ip'] = fields.get('ip', '0.0.0.0')
                    status_code = str(fields.get('status_code', '200'))
                    log_entry['status'] = 'FAILED' if status_code.startswith('4') or status_code.startswith('5') else 'SUCCESS'

                elif 'message' in event and isinstance(event['message'], str) and "userIdentity" in event['message']:
                    # This is a CloudTrail nested JSON message
                    try:
                        msg = json.loads(event['message'])
                        log_entry['event_id'] = msg.get('eventID', log_entry['event_id'])
                        log_entry['timestamp'] = msg.get('eventTime', log_entry['timestamp'])
                        user_id = msg.get('userIdentity', {})
                        log_entry['user_identity'] = user_id.get('principalId', user_id.get('type', 'unknown'))
                        log_entry['action'] = msg.get('eventName', 'unknown')
                        log_entry['source_ip'] = msg.get('sourceIPAddress', '0.0.0.0')
                        log_entry['user_agent'] = msg.get('userAgent', 'unknown')

                        err_code = msg.get('errorCode', None)
                        log_entry['status'] = 'FAILED' if err_code else 'SUCCESS'

                        req_params = msg.get('requestParameters', {})
                        if req_params and isinstance(req_params, dict):
                            role = req_params.get('roleArn', 'None')
                            if role != 'None':
                                log_entry['role_assumed'] = role.split('/')[-1] if '/' in role else role

                            # Track policy changes when present (Attach/Detach/PutRolePolicy, etc.)
                            policy_arn = req_params.get('policyArn') or req_params.get('policyARN')
                            policy_name = req_params.get('policyName')
                            if policy_arn and isinstance(policy_arn, str):
                                log_entry['policy_name'] = policy_arn.split('/')[-1]
                            elif policy_name:
                                log_entry['policy_name'] = str(policy_name)
                    except json.JSONDecodeError:
                        pass

                all_logs.append(log_entry)
            except Exception as e:
                print(f"Error parsing event: {e}")
                continue

    def _base_log_entry(event_id=None):
        return {
            "event_id": event_id or str(uuid.uuid4()),
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "provider": "AWS",
            "user_identity": "unknown",
            "action": "unknown",
            "status": "SUCCESS",
            "resource": "*",
            "role_assumed": "None",
            "policy_name": None,
            "source_ip": "0.0.0.0",
            "user_agent": "unknown",
        }

    def _looks_like_cloudtrail_event(obj):
        return isinstance(obj, dict) and any(k in obj for k in ("eventTime", "eventName", "userIdentity", "sourceIPAddress"))

    def _parse_cloudtrail_event(msg, event_id_override=None, timestamp_override=None):
        """
        Best-effort parser for a single CloudTrail event dict.
        Supports common keys:
          eventTime, eventName, userIdentity, sourceIPAddress, userAgent, errorCode, requestParameters
        """
        if not isinstance(msg, dict):
            return None

        entry = _base_log_entry(event_id=event_id_override)

        # Timestamp
        entry["timestamp"] = (
            msg.get("eventTime")
            or timestamp_override
            or entry["timestamp"]
        )

        # Action
        entry["action"] = msg.get("eventName", entry["action"])

        # Identity
        user_id = msg.get("userIdentity", {})
        if isinstance(user_id, dict):
            entry["user_identity"] = user_id.get("principalId") or user_id.get("type") or entry["user_identity"]

        # Network / client
        entry["source_ip"] = msg.get("sourceIPAddress", entry["source_ip"])
        entry["user_agent"] = msg.get("userAgent", entry["user_agent"])

        # Failure
        err_code = msg.get("errorCode", None)
        entry["status"] = "FAILED" if err_code else "SUCCESS"

        # Optional IAM enrichment
        req_params = msg.get("requestParameters", {})
        if isinstance(req_params, dict):
            role = req_params.get("roleArn") or req_params.get("roleARN")
            if role:
                entry["role_assumed"] = role.split("/")[-1] if "/" in role else role

            policy_arn = req_params.get("policyArn") or req_params.get("policyARN")
            policy_name = req_params.get("policyName")
            if policy_arn and isinstance(policy_arn, str):
                entry["policy_name"] = policy_arn.split("/")[-1]
            elif policy_name:
                entry["policy_name"] = str(policy_name)

        return entry

    for json_file in glob.glob(os.path.join(LOGS_DIR, '*.json')):
        with open(json_file, 'r', encoding='utf-8') as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                continue
                
            if isinstance(data, dict) and 'logEvents' in data:
                logGroup = data.get('logGroup', 'Unknown')
                _process_cloudwatch_container(data, logGroup)
            elif _looks_like_cloudtrail_event(data):
                entry = _parse_cloudtrail_event(data)
                if entry:
                    all_logs.append(entry)
            elif isinstance(data, list):
                for item in data:
                    if _looks_like_cloudtrail_event(item):
                        entry = _parse_cloudtrail_event(item)
                        if entry:
                            all_logs.append(entry)

    # Ingest JSONL files (each line is a JSON object).
    for jsonl_file in glob.glob(os.path.join(LOGS_DIR, '*.jsonl')):
        with open(jsonl_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                logGroup = data.get('logGroup', 'Unknown') if isinstance(data, dict) else 'Unknown'
                if isinstance(data, dict) and 'logEvents' in data:
                    _process_cloudwatch_container(data, logGroup)
                elif _looks_like_cloudtrail_event(data):
                    entry = _parse_cloudtrail_event(data)
                    if entry:
                        all_logs.append(entry)
    
    for csv_file in glob.glob(os.path.join(LOGS_DIR, '*.csv')):
        try:
            csv_df = pd.read_csv(csv_file)
            for _, row in csv_df.iterrows():
                # Adapt CSV security dataset into logs
                log_entry = {
                    "event_id": str(uuid.uuid4()),
                    "timestamp": datetime.utcnow().isoformat() + "Z", # Dataset lacks timestamp
                    "provider": "CloudDataset",
                    "user_identity": "system",
                    "action": str(row.get('Issue_Type', 'unknown')),
                    "status": "FAILED" if str(row.get('Mitigation')) == "None" else "SUCCESS",
                    "resource": str(row.get('Sector', '*')),
                    "role_assumed": "None",
                    "source_ip": "0.0.0.0",
                    "user_agent": "None"
                }
                all_logs.append(log_entry)
        except Exception as e:
            print(f"Error parsing CSV: {e}")
    
    df = pd.DataFrame(all_logs)
    if not df.empty:
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df = df.sort_values(by='timestamp', ascending=False)
    
    # Save the parsed logs to RAW_LOGS_DIR so other scripts can access them inside evidence if needed
    from config import RAW_LOGS_DIR
    if not df.empty:
        os.makedirs(RAW_LOGS_DIR, exist_ok=True)
        df.to_csv(os.path.join(RAW_LOGS_DIR, 'ingested_logs.csv'), index=False)
        
    return df
