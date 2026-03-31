"""
permission_tracker.py

Permission Change Tracker
-------------------------
Tracks IAM-related permission/role change operations using existing log data.

Detects a simple "PRIVILEGE_ESCALATION" signal when AdministratorAccess (or similar)
high-privilege policies are attached/updated.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pandas as pd


_CHANGE_ACTION_KEYWORDS = (
    "attachpolicy",
    "detachpolicy",
    "attachuserpolicy",
    "detachuserpolicy",
    "attachrolepolicy",
    "detachrolepolicy",
    "createrole",
    "updaterole",
    "putrolepolicy",
    "delete-role-policy",
)


def _normalize_action(action: Any) -> str:
    return str(action or "").strip()


def _is_permission_change_action(action: Any) -> bool:
    s = _normalize_action(action).lower().replace(" ", "")
    return any(k in s for k in _CHANGE_ACTION_KEYWORDS)


def _looks_like_admin_policy(policy_name: Any) -> bool:
    s = str(policy_name or "").lower()
    return "administratoraccess" in s or (s.startswith("admin") and "access" in s) or s == "admin"


def track_permission_changes(df: pd.DataFrame) -> List[Dict[str, Any]]:
    """
    Return a chronological list of IAM permission change events.

    Output schema:
      {
        timestamp, event_id, user, action, status,
        role, resource, source_ip, policy_name,
        flag: "PRIVILEGE_ESCALATION" | None,
        details: <short string>
      }
    """
    if df is None or df.empty:
        return []

    needed = {"event_id", "timestamp", "user_identity", "action", "status", "source_ip"}
    if not needed.issubset(set(df.columns)):
        return []

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)

    # Filter to likely permission-change actions.
    changes = work[work["action"].apply(_is_permission_change_action)].copy()
    if changes.empty:
        return []

    # Keep it chronological (oldest first) for timeline display.
    changes = changes.sort_values("timestamp", ascending=True)

    out: List[Dict[str, Any]] = []
    for _, row in changes.iterrows():
        policy_name = row["policy_name"] if "policy_name" in changes.columns else None
        role = row["role_assumed"] if "role_assumed" in changes.columns else None
        resource = row["resource"] if "resource" in changes.columns else None

        flag: Optional[str] = None
        if _looks_like_admin_policy(policy_name):
            flag = "PRIVILEGE_ESCALATION"

        out.append(
            {
                "timestamp": row["timestamp"].isoformat() if pd.notna(row["timestamp"]) else None,
                "event_id": row["event_id"],
                "user": str(row["user_identity"]),
                "action": _normalize_action(row["action"]),
                "status": str(row["status"]),
                "role": str(role) if role is not None else None,
                "resource": str(resource) if resource is not None else None,
                "source_ip": str(row["source_ip"]),
                "policy_name": str(policy_name) if policy_name not in (None, "", "N/A") else None,
                "flag": flag,
                "details": "High-privilege policy assignment detected." if flag else "IAM permission/role change detected.",
            }
        )

    return out

