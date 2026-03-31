import hashlib
import json
import os
from datetime import datetime
from config import RAW_LOGS_DIR, EVIDENCE_DIR

LEDGER_FILE = os.path.join(EVIDENCE_DIR, 'evidence_ledger.json')

def generate_file_hash(filepath):
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def update_evidence_ledger():
    ledger = {}
    if os.path.exists(LEDGER_FILE):
        with open(LEDGER_FILE, 'r') as f:
            ledger = json.load(f)
            
    files = [os.path.join(RAW_LOGS_DIR, f) for f in os.listdir(RAW_LOGS_DIR) if os.path.isfile(os.path.join(RAW_LOGS_DIR, f))]
    
    updated = False
    for filepath in files:
        filename = os.path.basename(filepath)
        file_hash = generate_file_hash(filepath)
        if filename not in ledger or ledger[filename]['hash'] != file_hash:
            ledger[filename] = {
                'hash': file_hash,
                'timestamp_hashed': datetime.utcnow().isoformat() + "Z"
            }
            updated = True
            
    if updated:
        with open(LEDGER_FILE, 'w') as f:
            json.dump(ledger, f, indent=4)
            
    return ledger

def verify_integrity():
    if not os.path.exists(LEDGER_FILE):
        return {"status": "error", "message": "Ledger not found."}
        
    with open(LEDGER_FILE, 'r') as f:
        ledger = json.load(f)
        
    results = []
    tampered = False
    for filename, record in ledger.items():
        filepath = os.path.join(RAW_LOGS_DIR, filename)
        expected_hash = record.get("hash")
        timestamp_hashed = record.get("timestamp_hashed")
        if not os.path.exists(filepath):
            # Evidence file is missing; we still surface the last known hash.
            results.append(
                {
                    "file": filename,
                    "status": "MISSING",
                    "hash": expected_hash,
                    "timestamp_hashed": timestamp_hashed,
                }
            )
            tampered = True
            continue
            
        current_hash = generate_file_hash(filepath)
        if current_hash == expected_hash:
            results.append(
                {
                    "file": filename,
                    "status": "INTACT",
                    "hash": current_hash,
                    "timestamp_hashed": timestamp_hashed,
                }
            )
        else:
            results.append(
                {
                    "file": filename,
                    "status": "TAMPERED",
                    "hash": current_hash,
                    "timestamp_hashed": timestamp_hashed,
                }
            )
            tampered = True
            
    return {"status": "tampered" if tampered else "secure", "details": results}
