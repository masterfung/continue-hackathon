"""Composio + Supabase database client for user management."""
from __future__ import annotations

import os
import json
import time

from dotenv import load_dotenv
from loguru import logger

load_dotenv()

# Lazy-load Composio to avoid import errors if not configured
_composio_client = None
_conn_data = None

SUPABASE_PROJECT_REF = os.getenv("SUPABASE_PROJECT_REF", "")
SUPABASE_ACCESS_TOKEN = os.getenv("SUPABASE_ACCESS_TOKEN", "")


def _get_client():
    """Lazy-init Composio client and connection data."""
    global _composio_client, _conn_data
    if _composio_client is None:
        from composio import Composio
        _composio_client = Composio()
        _conn_data = {
            "authScheme": "API_KEY",
            "toolkitSlug": "supabase",
            "val": {
                "token": SUPABASE_ACCESS_TOKEN,
                "bearer_token": SUPABASE_ACCESS_TOKEN,
                "base_url": "https://api.supabase.com",
            },
        }
    return _composio_client, _conn_data


def _run_sql(query: str, read_only: bool = False) -> dict:
    """Execute SQL via Composio → Supabase."""
    c, conn = _get_client()
    t0 = time.time()
    result = c.tools.execute(
        slug="SUPABASE_BETA_RUN_SQL_QUERY",
        arguments={"query": query, "ref": SUPABASE_PROJECT_REF, "read_only": read_only},
        user_id="default",
        custom_connection_data=conn,
        dangerously_skip_version_check=True,
    )
    ms = (time.time() - t0) * 1000
    logger.info(f"[Composio/Supabase] SQL ({ms:.0f}ms): {query[:80]}...")
    return result


def _escape(val: str) -> str:
    """Basic SQL string escape (replace single quotes)."""
    if val is None:
        return ""
    return str(val).replace("'", "''")


# ============================================================
# CRUD Operations
# ============================================================

def lookup_user(phone: str) -> dict | None:
    """Look up a user by phone number. Returns user dict or None."""
    if not phone or not SUPABASE_PROJECT_REF:
        return None

    query = f"SELECT * FROM public.users WHERE phone_number = '{_escape(phone)}' LIMIT 1;"
    result = _run_sql(query, read_only=True)

    if result.get("successful") and result.get("data", {}).get("result"):
        rows = result["data"]["result"]
        if rows:
            logger.info(f"[DB] Found user: {rows[0].get('full_name', '?')} (+{phone})")
            return rows[0]

    return None


def create_user(phone: str, full_name: str, passcode: str) -> bool:
    """Create a new user with phone, name, and passcode."""
    query = (
        f"INSERT INTO public.users (phone_number, full_name, passcode, call_count) "
        f"VALUES ('{_escape(phone)}', '{_escape(full_name)}', '{_escape(passcode)}', 1) "
        f"ON CONFLICT (phone_number) DO UPDATE SET "
        f"full_name = '{_escape(full_name)}', passcode = '{_escape(passcode)}' "
        f"RETURNING id;"
    )
    result = _run_sql(query)
    success = result.get("successful", False)
    if success:
        logger.info(f"[DB] Created user: {full_name} (+{phone})")
    else:
        logger.error(f"[DB] Failed to create user: {result.get('error')}")
    return success


def update_user_profile(phone: str, fields: dict) -> bool:
    """Update user profile fields from parsed conversation data."""
    if not fields:
        return True

    # Build SET clause only for non-None fields
    set_parts = []
    for key, value in fields.items():
        if value is None:
            continue
        # Only allow known columns
        if key in ("full_name", "airline_preference", "reward_number",
                    "home_airport", "seat_preference", "age", "city"):
            if key == "age":
                set_parts.append(f"{key} = {int(value)}")
            else:
                set_parts.append(f"{key} = '{_escape(str(value))}'")

    if not set_parts:
        return True

    set_clause = ", ".join(set_parts)
    query = f"UPDATE public.users SET {set_clause} WHERE phone_number = '{_escape(phone)}';"
    result = _run_sql(query)
    success = result.get("successful", False)
    if success:
        logger.info(f"[DB] Updated profile for +{phone}: {list(fields.keys())}")
    return success


def increment_call_count(phone: str) -> bool:
    """Increment the call count for a user."""
    query = f"UPDATE public.users SET call_count = call_count + 1 WHERE phone_number = '{_escape(phone)}';"
    result = _run_sql(query)
    return result.get("successful", False)


def verify_passcode(phone: str, digits: str) -> bool:
    """Verify a user's passcode. Returns True if correct."""
    user = lookup_user(phone)
    if not user:
        return False
    return user.get("passcode", "") == digits
