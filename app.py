from flask import Flask, render_template, request, jsonify, redirect, url_for, send_file, send_from_directory, abort
import threading
import os
from datetime import datetime
import pandas as pd
from config import BASE_DIR, REPORTS_DIR
from werkzeug.utils import secure_filename

# Import modules
from modules.log_collector import generate_mock_logs, collect_logs
from modules.hash_integrity import update_evidence_ledger, verify_integrity
from modules.log_normalizer import normalize_logs
from modules.policy_analyzer import analyze_policies
from modules.graph_analysis import build_iam_graph
from modules.anomaly_detection import detect_anomalies
from modules.threat_correlation import map_to_mitre
from modules.risk_engine import calculate_risk
from modules.report_generator import generate_report
from modules.login_analyzer import analyze_login_patterns
from modules.permission_tracker import track_permission_changes
from modules.user_risk_profiler import profile_user_risk

# advanced visualization modules
from modules.iam_graph import generate_iam_graph
from modules.timeline_visualizer import generate_timeline
from modules.risk_visualizer import generate_risk_dashboard
from modules.geo_visualizer import generate_geo_map
from modules.heatmap_visualizer import generate_alert_heatmap
from modules.permission_visualizer import generate_permission_graph
from modules.pdf_report import generate_forensic_pdf

app = Flask(__name__)

recent_analysis = {}


def _safe_visual(name, fn, *args, **kwargs):
    """
    Run optional visualization generators without breaking core analysis.
    """
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        print(f"[-] Visualization '{name}' failed: {exc}")
        return f"<div class='mono-text' style='color:#94a3b8'>Visualization unavailable: {name} ({exc})</div>"


def _ui_metrics(data):
    report = (data or {}).get("report", {})
    risk_level = ((report.get("risk_assessment") or {}).get("risk_level") or "").upper()
    alerts_count = len(report.get("suspicious_logins", []) or [])
    return {
        "high_risk": risk_level == "HIGH",
        "alerts_count": alerts_count,
    }


def _start_analysis_thread():
    """
    Start the existing analysis pipeline in a background thread.
    This is shared by both `/run_analysis` and `/upload_logs`.
    """
    global recent_analysis

    def process_data():
        global recent_analysis
        try:
            print("[*] Starting Data Collection...")
            df = collect_logs()
            df = normalize_logs(df)

            print("[*] Ensuring Evidence Integrity...")
            update_evidence_ledger()
            integrity_status = verify_integrity()

            print("[*] Running Analysis Modules (Simulated Parallelism)...")
            violations = analyze_policies(df)
            graph_data = build_iam_graph(df)
            anomalies = detect_anomalies(df)
            threats = map_to_mitre(df)

            suspicious_logins = analyze_login_patterns(df)
            permission_changes = track_permission_changes(df)

            user_risk = profile_user_risk(
                df=df,
                suspicious_logins=suspicious_logins,
                permission_changes=permission_changes,
                anomalies=anomalies,
            )

            print("[*] Calculating Risk...")
            risk = calculate_risk(anomalies, violations, threats)

            print("[*] Generating Report and Visualizations...")
            iam_graph_html = _safe_visual("iam_graph", generate_iam_graph, df)
            timeline_html = _safe_visual("timeline", generate_timeline, df)
            risk_dash_html = _safe_visual("risk_dashboard", generate_risk_dashboard, user_risk)
            geo_map_html = _safe_visual("geo_map", generate_geo_map, df)
            heatmap_html = _safe_visual("alert_heatmap", generate_alert_heatmap, df)
            permission_html = _safe_visual("permission_graph", generate_permission_graph, df)

            timeline_df = df.head(10).copy()
            if 'timestamp' in timeline_df.columns:
                timeline_df['timestamp'] = timeline_df['timestamp'].apply(
                    lambda ts: ts.isoformat() if pd.notna(ts) else None
                )

            analysis_data = {
                "violations": violations,
                "graph": graph_data,
                "anomalies": anomalies,
                "threats": threats,
                "risk": risk,
                "suspicious_logins": suspicious_logins,
                "permission_changes": permission_changes,
                "user_risk": user_risk,
                "dataframe_head": timeline_df.to_dict('records'),  # For timeline
                "iam_graph_html": iam_graph_html,
                "timeline_html": timeline_html,
                "risk_dash_html": risk_dash_html,
                "geo_map_html": geo_map_html,
                "heatmap_html": heatmap_html,
                "permission_html": permission_html,
            }

            _, report = generate_report(integrity_status, analysis_data)

            recent_analysis = {
                "status": "completed",
                "report": report,
                "integrity": integrity_status,
                "iam_graph_html": analysis_data.get("iam_graph_html"),
                "timeline_html": analysis_data.get("timeline_html"),
                "risk_dash_html": analysis_data.get("risk_dash_html"),
                "geo_map_html": analysis_data.get("geo_map_html"),
                "heatmap_html": analysis_data.get("heatmap_html"),
                "permission_html": analysis_data.get("permission_html"),
            }
            print("[+] Analysis Complete.")
        except Exception as exc:
            recent_analysis = {
                "status": "failed",
                "error": str(exc),
            }
            print(f"[-] Analysis failed: {exc}")

    recent_analysis = {"status": "running"}
    thread = threading.Thread(target=process_data, daemon=True)
    thread.start()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/run_analysis', methods=['POST'])
def run_analysis():
    _start_analysis_thread()
    return redirect(url_for('dashboard'))


@app.route('/upload_logs', methods=['POST'])
def upload_logs():
    """
    Upload new log files (JSON/CSV) into `../logs/` and then re-run analysis.
    """
    global recent_analysis

    # Logs directory is sibling to `cloud-iam-forensics/` inside the IAM workspace.
    logs_dir = os.path.join(os.path.dirname(BASE_DIR), 'logs')
    os.makedirs(logs_dir, exist_ok=True)

    uploaded = request.files.getlist('log_files')
    if not uploaded:
        return redirect(url_for('dashboard'))

    allowed = {'.json', '.jsonl', '.csv'}
    saved_any = False

    for f in uploaded:
        if not f or not f.filename:
            continue
        filename = secure_filename(f.filename)
        ext = os.path.splitext(filename)[1].lower()
        if ext not in allowed:
            continue

        # Avoid overwriting: prefix with UTC timestamp if name already exists.
        dest_name = filename
        dest_path = os.path.join(logs_dir, dest_name)
        if os.path.exists(dest_path):
            ts = datetime.utcnow().strftime('%Y%m%d%H%M%S')
            dest_name = f"{ts}_{dest_name}"
            dest_path = os.path.join(logs_dir, dest_name)

        f.save(dest_path)
        saved_any = True

    if saved_any:
        _start_analysis_thread()

    return redirect(url_for('dashboard'))

@app.route('/dashboard')
def dashboard():
    global recent_analysis
    metrics = _ui_metrics(recent_analysis)
    if recent_analysis.get('status') == 'running':
        return render_template('dashboard.html', loading=True, active_page='dashboard', **metrics)
    return render_template('dashboard.html', loading=False, data=recent_analysis or None, active_page='dashboard', **metrics)

@app.route('/api/status')
def api_status():
    global recent_analysis
    return jsonify({"status": recent_analysis.get("status", "idle")})


def _render_analytic_view(page_title, section_title, html_key, active_page):
    global recent_analysis
    metrics = _ui_metrics(recent_analysis)
    if recent_analysis.get("status") == "running":
        return render_template(
            "analytic_view.html",
            loading=True,
            page_title=page_title,
            section_title=section_title,
            content_html="",
            active_page=active_page,
            **metrics,
        )

    content_html = ""
    if recent_analysis.get("status") == "completed":
        content_html = (recent_analysis.get(html_key) or "<p class='mono-text'>No visualization available.</p>")

    return render_template(
        "analytic_view.html",
        loading=False,
        page_title=page_title,
        section_title=section_title,
        content_html=content_html,
        data=recent_analysis or None,
        active_page=active_page,
        **metrics,
    )


@app.route('/iam-graph')
def iam_graph_view():
    global recent_analysis
    metrics = _ui_metrics(recent_analysis)
    if recent_analysis.get("status") == "running":
        return render_template("iam_graph.html", loading=True, active_page="iam_graph", **metrics)
    return render_template("iam_graph.html", loading=False, data=recent_analysis or None, active_page="iam_graph", **metrics)


@app.route('/timeline')
def timeline_view():
    return _render_analytic_view("Attack Timeline — NexusSec", "Attack Timeline", "timeline_html", "timeline")


@app.route('/risk')
def risk_view():
    return _render_analytic_view("Risk Dashboard — NexusSec", "Risk Dashboard", "risk_dash_html", "risk")


@app.route('/geo-map')
def geo_map_view():
    return _render_analytic_view("Geo Map — NexusSec", "Login Geo Map", "geo_map_html", "geo_map")


@app.route('/heatmap')
def heatmap_view():
    return _render_analytic_view("Heatmap — NexusSec", "Alert Heatmap", "heatmap_html", "heatmap")


@app.route('/permissions')
def permissions_view():
    return _render_analytic_view("Permission Analysis — NexusSec", "Permission Action Frequency", "permission_html", "permissions")


@app.route('/reports')
def reports_view():
    global recent_analysis
    metrics = _ui_metrics(recent_analysis)
    files = []
    if os.path.exists(REPORTS_DIR):
        for name in sorted(os.listdir(REPORTS_DIR), reverse=True):
            if name.lower().endswith((".pdf", ".json")):
                files.append(name)
    return render_template(
        "reports.html",
        loading=(recent_analysis.get("status") == "running"),
        data=recent_analysis or None,
        report_files=files,
        active_page="reports",
        **metrics,
    )


@app.route('/reports/file/<path:filename>')
def reports_file(filename):
    safe_name = os.path.basename(filename)
    full_path = os.path.join(REPORTS_DIR, safe_name)
    if not os.path.exists(full_path):
        abort(404)
    return send_from_directory(REPORTS_DIR, safe_name, as_attachment=True)


@app.route('/download_report')
def download_report():
    """
    Generate and download a professional forensic PDF from current analysis.
    """
    global recent_analysis
    if recent_analysis.get("status") != "completed" or not recent_analysis.get("report"):
        return redirect(url_for("dashboard"))

    pdf_path = generate_forensic_pdf(
        report=recent_analysis["report"],
        integrity=recent_analysis.get("integrity", {}),
        system_name="NexusSec IAM Forensics Platform",
    )
    return send_file(pdf_path, as_attachment=True, download_name=os.path.basename(pdf_path))

if __name__ == '__main__':
    print("[*] Starting Flask server...")
    app.run(debug=True, port=5000)
