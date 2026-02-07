"""You.com Search API client - provides real-time web search for the voice agent."""
from __future__ import annotations

import os
import requests
from dotenv import load_dotenv
from loguru import logger

load_dotenv()

YOU_API_KEY = os.getenv("YOU_API_KEY", "")
YOU_API_URL = "https://ydc-index.io/v1/search"


def search(query: str, count: int = 3) -> str:
    """Search the web via You.com and return a concise text summary for the LLM.

    Returns a string of search snippets the LLM can use to ground its response.
    Returns empty string if no API key or search fails.
    """
    if not YOU_API_KEY:
        logger.warning("[You.com] No API key configured")
        return ""

    try:
        resp = requests.get(
            YOU_API_URL,
            params={"query": query, "count": count, "country": "US"},
            headers={"X-API-Key": YOU_API_KEY},
            timeout=5,
        )
        resp.raise_for_status()
        data = resp.json()

        results = data.get("results", {})
        web_results = results.get("web", [])

        if not web_results:
            return ""

        # Build concise context from snippets
        parts = []
        for r in web_results[:count]:
            title = r.get("title", "")
            snippets = r.get("snippets", [])
            snippet_text = " ".join(snippets[:2]) if snippets else r.get("description", "")
            if title and snippet_text:
                parts.append(f"- {title}: {snippet_text}")

        context = "\n".join(parts)
        logger.info(f"[You.com] Search '{query[:50]}' returned {len(parts)} results")
        return context

    except Exception as e:
        logger.warning(f"[You.com] Search failed: {e}")
        return ""


def search_flights(
    origin: str,
    destination: str,
    departure_date: str = "",
    return_date: str = "",
    airline: str = "",
    cabin_class: str = "",
    time_preference: str = "",
) -> str:
    """Search for flight information using You.com web search.

    Args:
        origin: Departure city or airport code, e.g. 'New York' or 'JFK'.
        destination: Arrival city or airport code, e.g. 'Paris' or 'CDG'.
        departure_date: Outbound date, e.g. 'May 12' or '2026-05-12'.
        return_date: Return date for round trips, e.g. 'June 1'.
        airline: Preferred airline, e.g. 'Air France'.
        cabin_class: Cabin class such as 'economy', 'business', or 'first class'.
        time_preference: Preferred time of day such as 'morning', 'afternoon', or 'evening'.

    Returns:
        A string of search result snippets with flight info.
    """
    parts = []
    if airline:
        parts.append(airline)
    parts.append("flights from")
    parts.append(origin)
    parts.append("to")
    parts.append(destination)
    if departure_date:
        parts.append(departure_date)
    if return_date:
        parts.append(f"return {return_date}")
    if cabin_class:
        parts.append(cabin_class)
    if time_preference:
        parts.append(f"{time_preference} departure")
    parts.append("schedule times prices")

    query = " ".join(parts)
    logger.info(f"[You.com] Flight query: {query}")
    return search(query, count=5)
