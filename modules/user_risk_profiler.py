"""
user_risk_profiler.py

User Risk Profiling
-------------------
Computes a per-user risk score using:
  - failed logins × 2
  - suspicious logins × 3
  - privilege changes × 5
  - anomaly detection count (if available) × 1

Risk level bands:
  0–5   -> LOW
  6–15  -> MEDIUM
  > 15  -> HIGH
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

import pandas as pd


def _risk_level(score: int) -> str:
    if score > 15:
        return "HIGH"
    if score >= 6:
        return "MEDIUM"
    return "LOW"


def profile_user_risk(
    df: pd.DataFrame,
    suspicious_logins: List[Dict[str, Any]],
    permission_changes: List[Dict[str, Any]],
    anomalies: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Return:
      { user: { "score": X, "level": "HIGH", "factors": {...} } }
    """
    if df is None or df.empty:
        return {}

    # Count failed logins directly from the log dataframe.
    failed_login_counts = defaultdict(int)
    if {"user_identity", "action", "status"}.issubset(df.columns):
        work = df[["user_identity", "action", "status"]].copy()
        work["action_s"] = work["action"].astype(str).str.lower()
        work["status_s"] = work["status"].astype(str).str.upper()
        login_mask = (work["action_s"] == "login") | (work["action_s"].str.contains("login", na=False))
        failed_mask = login_mask & (work["status_s"] == "FAILED")
        for user, cnt in work[failed_mask].groupby(work["user_identity"].astype(str)).size().items():
            failed_login_counts[str(user)] += int(cnt)

    suspicious_login_counts = defaultdict(int)
    for item in suspicious_logins or []:
        suspicious_login_counts[str(item.get("user", "unknown"))] += 1

    privilege_change_counts = defaultdict(int)
    for item in permission_changes or []:
        privilege_change_counts[str(item.get("user", "unknown"))] += 1

    anomaly_counts = defaultdict(int)
    for item in anomalies or []:
        anomaly_counts[str(item.get("user", "unknown"))] += 1

    # Compute score per user.
    users = set(failed_login_counts) | set(suspicious_login_counts) | set(privilege_change_counts) | set(anomaly_counts)
    results: Dict[str, Dict[str, Any]] = {}
    for user in sorted(users):
        failed = failed_login_counts.get(user, 0)
        suspicious = suspicious_login_counts.get(user, 0)
        priv = privilege_change_counts.get(user, 0)
        anom = anomaly_counts.get(user, 0)

        score = failed * 2 + suspicious * 3 + priv * 5 + anom
        results[user] = {
            "score": score,
            "level": _risk_level(score),
            "factors": {
                "failed_logins": failed,
                "suspicious_logins": suspicious,
                "privilege_changes": priv,
                "ml_anomalies": anom,
            },
        }

    return results

