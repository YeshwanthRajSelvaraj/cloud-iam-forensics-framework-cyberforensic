import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, 'data')
RAW_LOGS_DIR = os.path.join(DATA_DIR, 'raw_logs')
PROCESSED_LOGS_DIR = os.path.join(DATA_DIR, 'processed_logs')
EVIDENCE_DIR = os.path.join(DATA_DIR, 'evidence')
OUTPUTS_DIR = os.path.join(BASE_DIR, 'outputs')
REPORTS_DIR = os.path.join(OUTPUTS_DIR, 'reports')

DIRS = [RAW_LOGS_DIR, PROCESSED_LOGS_DIR, EVIDENCE_DIR, REPORTS_DIR]
for _dir in DIRS:
    os.makedirs(_dir, exist_ok=True)

GRAPH_OUTPUT = os.path.join(BASE_DIR, 'static', 'iam_graph.png')
