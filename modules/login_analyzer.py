"""
login_analyzer.py

Suspicious Login Pattern Detection
---------------------------------
Uses the existing normalized log dataframe to flag suspicious authentication behavior:

- BRUTE_FORCE: multiple failed login attempts by the same user (threshold > 5)
- UNUSUAL_TIME: login events during unusual hours (default 00:00–05:00)
- IP_ANOMALY: frequent IP changes for the same user (simple heuristic)

This module is intentionally lightweight and rule-based for forensic triage.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Tuple

import pandas as pd


def _is_login_action(action: Any) -> bool:
    """
    Best-effort classifier for login events across providers.
    """
    s = str(action or "").strip().lower()
    # Handles dataset forms ("login") + CloudTrail ("ConsoleLogin") + other variants.
    return s == "login" or "login" in s


def analyze_login_patterns(
    df: pd.DataFrame,
    failed_threshold: int = 5,
    unusual_hours: Tuple[int, int] = (0, 5),
    ip_unique_threshold: int = 3,
) -> List[Dict[str, Any]]:
    """
    Return a list of flagged login-related events.

    Output schema (per event):
      {
        event_id, timestamp, user, source_ip, action, status,
        suspicion_type: "BRUTE_FORCE" | "UNUSUAL_TIME" | "IP_ANOMALY",
        details: <short human-readable string>
      }
    """
    if df is None or df.empty:
        return []

    required_cols = {"event_id", "timestamp", "user_identity", "action", "status", "source_ip"}
    missing = required_cols - set(df.columns)
    if missing:
        # If logs are missing expected columns, fail closed without breaking pipeline.
        return []

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work["action_s"] = work["action"].astype(str)
    work["status_s"] = work["status"].astype(str)
    work["user_s"] = work["user_identity"].astype(str)
    work["ip_s"] = work["source_ip"].astype(str)

    # Focus only on login-related events.
    login_df = work[work["action_s"].apply(_is_login_action)].copy()
    if login_df.empty:
        return []

    flagged: List[Dict[str, Any]] = []

    # 1) BRUTE_FORCE (failed logins per user > threshold)
    failed_login = login_df[login_df["status_s"].str.upper() == "FAILED"]
    failed_counts = failed_login.groupby("user_s").size().to_dict()
    brute_users = {u for u, c in failed_counts.items() if c > failed_threshold}
    if brute_users:
        for _, row in failed_login[failed_login["user_s"].isin(brute_users)].iterrows():
            flagged.append(
                {
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"].isoformat() if pd.notna(row["timestamp"]) else None,
                    "user": row["user_s"],
                    "source_ip": row["ip_s"],
                    "action": row["action_s"],
                    "status": row["status_s"],
                    "suspicion_type": "BRUTE_FORCE",
                    "details": f"User has >{failed_threshold} failed login attempts ({failed_counts.get(row['user_s'], 0)} observed).",
                }
            )

    # 2) UNUSUAL_TIME (login events during unusual hours)
    start_h, end_h = unusual_hours
    login_df["hour"] = login_df["timestamp"].dt.hour
    unusual = login_df[(login_df["hour"].notna()) & (login_df["hour"] >= start_h) & (login_df["hour"] <= end_h)]
    for _, row in unusual.iterrows():
        flagged.append(
            {
                "event_id": row["event_id"],
                "timestamp": row["timestamp"].isoformat() if pd.notna(row["timestamp"]) else None,
                "user": row["user_s"],
                "source_ip": row["ip_s"],
                "action": row["action_s"],
                "status": row["status_s"],
                "suspicion_type": "UNUSUAL_TIME",
                "details": f"Login during unusual hours ({start_h:02d}:00–{end_h:02d}:59).",
            }
        )

    # 3) IP_ANOMALY (frequent IP changes for the same user)
    # Heuristic:
    # - If a user has > ip_unique_threshold unique IPs among login events,
    #   flag each transition where the IP differs from the previous event.
    login_df = login_df.sort_values("timestamp", ascending=True)
    ip_sets = login_df.groupby("user_s")["ip_s"].nunique().to_dict()
    ip_anom_users = {u for u, n in ip_sets.items() if n > ip_unique_threshold}

    last_ip: Dict[str, str] = {}
    for _, row in login_df.iterrows():
        user = row["user_s"]
        if user not in ip_anom_users:
            continue
        ip = row["ip_s"]
        prev = last_ip.get(user)
        if prev is not None and ip != prev:
            flagged.append(
                {
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"].isoformat() if pd.notna(row["timestamp"]) else None,
                    "user": user,
                    "source_ip": ip,
                    "action": row["action_s"],
                    "status": row["status_s"],
                    "suspicion_type": "IP_ANOMALY",
                    "details": f"Frequent IP changes detected (unique IPs: {ip_sets.get(user)}). Previous: {prev}, Current: {ip}.",
                }
            )
        last_ip[user] = ip

    # De-duplicate exact duplicates (same event_id + suspicion_type)
    deduped: List[Dict[str, Any]] = []
    seen = set()
    for item in flagged:
        key = (item.get("event_id"), item.get("suspicion_type"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)

    # Most recent first is usually most useful in a dashboard.
    deduped.sort(key=lambda x: (x.get("timestamp") or ""), reverse=True)
    return deduped

