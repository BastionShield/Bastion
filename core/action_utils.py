"""Canonical query action storage helpers."""


def query_action_detail(action):
    value = str(action or "allow").strip().lower().replace(" ", "_")
    return value or "allow"


def query_action_status(action):
    value = query_action_detail(action)
    if value in ("allow", "allowed", "guard"):
        return "allowed"
    if "block" in value or value in ("deny", "denied"):
        return "blocked"
    # Query history has only two outcomes; unknown legacy allow-like values
    # remain in the allowed bucket instead of disappearing from the UI.
    return "allowed"


def ensure_query_action_schema(conn):
    """Preserve old action codes, then normalize query_history.action in place."""
    columns = {row[1].lower() for row in conn.execute("PRAGMA table_info(query_history)").fetchall()}
    if "action_detail" in columns:
        return

    conn.execute("ALTER TABLE query_history ADD COLUMN action_detail TEXT")
    conn.execute(
        "UPDATE query_history SET action_detail = LOWER(TRIM(COALESCE(action, 'allow'))) "
        "WHERE action_detail IS NULL OR TRIM(action_detail) = ''"
    )
    conn.execute(
        "UPDATE query_history SET action = CASE "
        "WHEN LOWER(TRIM(COALESCE(action, ''))) IN ('allow', 'allowed', 'guard') THEN 'allowed' "
        "WHEN LOWER(TRIM(COALESCE(action, ''))) LIKE '%block%' "
        "OR LOWER(TRIM(COALESCE(action, ''))) IN ('deny', 'denied') THEN 'blocked' "
        "ELSE 'allowed' END"
    )
    conn.commit()


def ensure_query_history_indexes(conn):
    """Add indexes matching the normalized expressions used by dashboard queries."""
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_qh_lower_client_id "
        "ON query_history(LOWER(client_ip), id DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_qh_lower_domain_id "
        "ON query_history(LOWER(TRIM(domain)), id DESC)"
    )
