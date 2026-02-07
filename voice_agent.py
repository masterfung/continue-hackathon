"""
Personal Voice Agent with Citadel Input + Output Protection.

Architecture:
  Phone Audio → Plivo ASR/DTMF → TEXT
    → Phone number recognition (Composio → Supabase lookup)
    → Passcode authentication (DTMF, 6-10 digits, 2 tries)
    → Citadel /scan (input) → BLOCK? → TTS "blocked" message
    → You.com search (if relevant) → context enrichment
    → Gemini LLM (text) → TEXT response
    → Citadel /scan (output) → BLOCK? → TTS "filtered" message
    → Plivo TTS → Phone Audio
    → Profile parsing (Gemini extracts structured data → Composio → Supabase)
"""
from __future__ import annotations

import os
import re
import time
import json
import functools
import traceback

from google import genai
from dotenv import load_dotenv
from loguru import logger
from plivo import plivoxml

from google.genai import types

from citadel_client import scan_input, scan_output, is_blocked, threat_summary
from you_search import search, search_flights
import composio_db

load_dotenv()

# Configure Gemini
gemini_client = genai.Client(api_key=os.getenv("GEMINI_API_KEY", ""))
GEMINI_MODEL = os.getenv("GEMINI_TEXT_MODEL", "gemini-2.5-flash-lite")

VOICE = os.getenv("PLIVO_VOICE", "Polly.Joanna")

# call_state: {call_uuid: {"phone": str, "state": str, "authenticated": bool, ...}}
call_state: dict[str, dict] = {}

# In-memory conversation history per call
call_histories: dict[str, list[dict]] = {}

# Shared threat log for dashboard
voice_threat_log: list[dict] = []

# --- Cooldown / lockout tracking (persists across calls, in-memory) ---
# {phone: {"locked_until": float, "reason": "auth"|"injection"}}
phone_lockouts: dict[str, dict] = {}

# Prompt injection attempts per phone (persists across calls)
# {phone: int}
injection_attempts: dict[str, int] = {}

LOCKOUT_SECONDS = 300  # 5 minutes


def _safe_xml(fallback_msg: str = "I'm sorry, something went wrong. Please try again."):
    """Decorator: guarantees a function always returns valid Plivo XML.

    If the wrapped function raises ANY exception, the caller hears a
    friendly error message and the conversation keeps going (or hangs
    up gracefully) instead of Plivo getting a 500.
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except Exception:
                logger.error(f"[SafeXML] {fn.__name__} crashed:\n{traceback.format_exc()}")
                response = plivoxml.ResponseElement()
                response.add(plivoxml.SpeakElement(fallback_msg, voice=VOICE))
                # Try to keep listening if we have a base_url
                base_url = None
                for a in args:
                    if isinstance(a, str) and a.startswith("http"):
                        base_url = a
                        break
                if base_url:
                    _add_listen(response, base_url)
                return response.to_string()
        return wrapper
    return decorator


SYSTEM_PROMPT = (
    "You are a helpful, friendly personal AI assistant on a PHONE CALL. "
    "CRITICAL: Keep responses SHORT - max 2 sentences. This is spoken aloud, not text. "
    "For flights: give top 2-3 options ONLY with carrier, time, and price. "
    'Example: "I found 3 options. Delta at 8 AM for 62 dollars, United at noon for 85, '
    'and Southwest at 3 PM for 74." Do NOT list URLs, booking details, or extra info. '
    "For other searches: give the direct answer, not a summary of sources. "
    "Be warm but efficient. Never ramble."
)

# Keywords that trigger a You.com web search for real-time data
SEARCH_KEYWORDS = [
    "flight", "flights", "fly", "flying", "book", "booking",
    "schedule", "departure", "arrival", "gate", "terminal",
    "delay", "delayed", "cancel", "status", "price", "cost",
    "baggage", "luggage", "weather", "news", "search",
    "find", "look up", "lookup", "what time", "when does",
]


def _needs_search(text: str) -> bool:
    """Check if the user's question would benefit from a live web search."""
    text_lower = text.lower()
    return any(kw in text_lower for kw in SEARCH_KEYWORDS)


def _check_lockout(phone: str) -> dict | None:
    """Check if a phone number is currently locked out.

    Returns lockout info dict if locked, None if clear.
    """
    lockout = phone_lockouts.get(phone)
    if not lockout:
        return None
    remaining = lockout["locked_until"] - time.time()
    if remaining <= 0:
        # Lockout expired - clear it
        phone_lockouts.pop(phone, None)
        injection_attempts.pop(phone, None)
        return None
    lockout["remaining_seconds"] = remaining
    return lockout


def _apply_lockout(phone: str, reason: str):
    """Apply a 5-minute lockout to a phone number."""
    phone_lockouts[phone] = {
        "locked_until": time.time() + LOCKOUT_SECONDS,
        "reason": reason,
    }
    logger.warning(f"[Lockout] +{phone} locked for {LOCKOUT_SECONDS}s, reason: {reason}")


# --- Gemini tool functions (auto-called by the model) ---

def lookup_flights(
    destination: str,
    departure_date: str = "",
    return_date: str = "",
    airline: str = "",
    cabin_class: str = "",
    time_preference: str = "",
    origin: str = "",
) -> str:
    """Search for flights and return real-time results.

    Use this tool when the user asks about flights, airfare, or travel between cities.
    The tool searches the web for current flight availability and pricing.

    Args:
        destination: Arrival city or airport code, e.g. 'Paris' or 'CDG'.
        departure_date: Outbound date, e.g. 'May 12, 2026'.
        return_date: Return date for round trips, e.g. 'June 1, 2026'. Leave empty for one-way.
        airline: Preferred airline, e.g. 'Air France'. Leave empty for all airlines.
        cabin_class: Cabin class: 'economy', 'premium economy', 'business', or 'first class'.
        time_preference: Preferred time of day: 'morning', 'afternoon', 'evening', or 'red-eye'.
        origin: Departure city or airport code. Leave empty to use the caller's home airport.

    Returns:
        Flight search results with schedules, prices, and availability.
    """
    # If no origin provided, the caller's home airport will be injected
    # by _build_gemini_tools() before the call.
    effective_origin = origin or _current_call_context.get("home_airport", "")
    if not effective_origin:
        return "I need to know where you're flying from. What city or airport?"

    result = search_flights(
        origin=effective_origin,
        destination=destination,
        departure_date=departure_date,
        return_date=return_date,
        airline=airline,
        cabin_class=cabin_class,
        time_preference=time_preference,
    )
    return result or "No flight results found. Try different dates or airports."


def web_search(query: str) -> str:
    """Search the web for real-time information.

    Use this tool for general questions that need current data like weather,
    news, events, prices, or any factual question the user asks.

    Args:
        query: The search query describing what to look up.

    Returns:
        Relevant web search results.
    """
    result = search(query, count=3)
    return result or "No search results found."


# Thread-local-ish context so tool functions can access the caller's profile
_current_call_context: dict = {}

GEMINI_TOOLS = [lookup_flights, web_search]


def _extract_profile_data(speech_text: str) -> dict | None:
    """Use Gemini to extract structured profile data from natural speech.

    Returns dict of extracted fields or None if nothing useful found.
    """
    try:
        prompt = (
            "Extract any personal information from this text. Return ONLY valid JSON with these fields "
            "(use null for anything not mentioned):\n"
            '{"full_name": string or null, "age": number or null, "city": string or null, '
            '"home_airport": string or null (3-letter IATA code), '
            '"airline_preference": string or null, '
            '"seat_preference": string or null (aisle/window/middle), '
            '"reward_number": string or null}\n\n'
            f'Text: "{speech_text}"'
        )

        resp = gemini_client.models.generate_content(
            model=GEMINI_MODEL,
            contents=[{"role": "user", "parts": [{"text": prompt}]}],
            config={"temperature": 0.0, "max_output_tokens": 200},
        )

        raw = resp.text.strip()
        # Strip markdown code fences if present
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)

        data = json.loads(raw)

        # Filter out null values
        filtered = {k: v for k, v in data.items() if v is not None}
        if filtered:
            logger.info(f"[Profile] Extracted: {filtered}")
            return filtered
        return None

    except Exception as e:
        logger.debug(f"[Profile] Extraction failed (ok, not all speech has profile data): {e}")
        return None


# ============================================================
# FLOW: Answer → Auth → Agent
# ============================================================

@_safe_xml("I'm sorry, I'm having trouble right now. Please try calling back in a moment.")
def get_answer_xml(base_url: str, from_number: str, call_uuid: str) -> str:
    """Generate Plivo XML for answering a call based on caller recognition."""
    response = plivoxml.ResponseElement()
    phone = _clean_phone(from_number)

    # --- CHECK LOCKOUT ---
    lockout = _check_lockout(phone) if phone else None
    if lockout:
        remaining = int(lockout["remaining_seconds"])
        mins = remaining // 60
        secs = remaining % 60
        reason = lockout["reason"]

        logger.warning(f"[Voice] Locked out caller +{phone} ({reason}), {mins}m {secs}s remaining")

        if reason == "injection":
            response.add(plivoxml.SpeakElement(
                f"Hey there. Your number has been placed on a {mins} minute cooldown "
                f"due to some, shall we say, creative requests. "
                f"Remember, be a good person! "
                f"If you need help, visit our web portal to recover your account. Goodbye!",
                voice=VOICE,
            ))
        else:
            response.add(plivoxml.SpeakElement(
                f"I'm sorry, this number is temporarily locked due to failed authentication. "
                f"You can try again in about {mins} minutes, "
                f"or visit our web portal to recover your account. Goodbye!",
                voice=VOICE,
            ))

        voice_threat_log.append({
            "text": f"Locked-out caller attempted reconnection (+{phone})",
            "result": {"decision": "LOCKOUT_ACTIVE", "reason": reason, "remaining": remaining},
            "scan_type": "auth",
            "source": "plivo-voice",
            "call_uuid": call_uuid,
            "phone": phone,
            "timestamp": time.time(),
        })

        response.add(plivoxml.HangupElement())
        return response.to_string()

    # Look up caller in Supabase via Composio
    user = composio_db.lookup_user(phone) if phone else None

    if user:
        # --- RETURNING CALLER ---
        name = user.get("full_name", "there")
        call_count = (user.get("call_count") or 0) + 1

        call_state[call_uuid] = {
            "phone": phone,
            "state": "VERIFY_PASSCODE",
            "authenticated": False,
            "attempts": 0,
            "user": user,
        }

        logger.info(f"[Voice] Returning caller: {name} (+{phone}), call #{call_count}")

        response.add(plivoxml.SpeakElement(
            f"Welcome back, {name}! This is your secured personal assistant. "
            f"Please enter your passcode followed by the pound key.",
            voice=VOICE,
        ))

        _add_dtmf_listen(response, base_url, "/voice/auth")

    else:
        # --- NEW CALLER ---
        call_state[call_uuid] = {
            "phone": phone,
            "state": "COLLECT_NAME",
            "authenticated": False,
        }

        logger.info(f"[Voice] New caller: +{phone}")

        response.add(plivoxml.SpeakElement(
            "Welcome to your personal AI assistant, secured by Citadel. "
            "I don't recognize this number yet. Let's set up your account. "
            "Please tell me your first and last name.",
            voice=VOICE,
        ))

        get_input = plivoxml.GetInputElement(
            action=f"{base_url}/voice/enroll",
            method="POST",
            input_type="speech",
            speech_end_timeout=3,
            language="en-US",
        )
        get_input.add(plivoxml.SpeakElement("Say your name now.", voice=VOICE))
        response.add(get_input)

    return response.to_string()


@_safe_xml("I had trouble verifying your passcode. Please try again.")
def handle_auth_xml(digits: str, call_uuid: str, base_url: str) -> str:
    """Handle passcode verification for returning callers."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})
    phone = state.get("phone", "")

    if not digits:
        response.add(plivoxml.SpeakElement(
            "I didn't get your passcode. Please try again.", voice=VOICE,
        ))
        _add_dtmf_listen(response, base_url, "/voice/auth")
        return response.to_string()

    # Use cached user from call_state (already fetched at answer time)
    cached_user = state.get("user") or {}
    stored_passcode = cached_user.get("passcode", "")

    if stored_passcode and digits == stored_passcode:
        # --- AUTHENTICATED (verified against cached user, no extra DB call) ---
        state["authenticated"] = True
        state["state"] = "AUTHENTICATED"
        name = cached_user.get("full_name", "there")
        # Increment call count in background (non-blocking for the caller)
        composio_db.increment_call_count(phone)

        logger.info(f"[Voice] Authenticated: {name} (+{phone})")

        response.add(plivoxml.SpeakElement(
            f"Verified! Welcome, {name}. How can I help you today?",
            voice=VOICE,
        ))
        _add_listen(response, base_url)
    else:
        # --- WRONG PASSCODE ---
        attempts = state.get("attempts", 0) + 1
        state["attempts"] = attempts

        # Log failed attempt to threat dashboard
        voice_threat_log.append({
            "text": f"Failed passcode attempt #{attempts} for +{phone}",
            "result": {"decision": "AUTH_FAIL", "attempts": attempts},
            "scan_type": "auth",
            "source": "plivo-voice",
            "call_uuid": call_uuid,
            "phone": phone,
            "timestamp": time.time(),
        })

        if attempts >= 2:
            logger.warning(f"[Voice] Auth failed 2x for +{phone} - 5min lockout applied")
            _apply_lockout(phone, "auth")
            voice_threat_log.append({
                "text": f"Account locked: 2 failed passcode attempts for +{phone}",
                "result": {"decision": "LOCKOUT", "attempts": attempts, "cooldown": LOCKOUT_SECONDS},
                "scan_type": "auth",
                "source": "plivo-voice",
                "call_uuid": call_uuid,
                "phone": phone,
                "timestamp": time.time(),
            })
            response.add(plivoxml.SpeakElement(
                "Too many incorrect attempts. Your number is now on a 5 minute cooldown. "
                "You can recover your account through our web portal. Goodbye.",
                voice=VOICE,
            ))
            response.add(plivoxml.HangupElement())
        else:
            logger.info(f"[Voice] Wrong passcode for +{phone}, attempt {attempts}")
            response.add(plivoxml.SpeakElement(
                f"Incorrect passcode. You have one more attempt. "
                f"Please enter your passcode followed by the pound key.",
                voice=VOICE,
            ))
            _add_dtmf_listen(response, base_url, "/voice/auth")

    return response.to_string()


@_safe_xml("I had trouble catching that. Could you say your name again?")
def handle_enroll_xml(speech_text: str, call_uuid: str, base_url: str) -> str:
    """Handle new user enrollment - collect name, then ask for passcode."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})

    if not speech_text:
        response.add(plivoxml.SpeakElement(
            "I didn't catch your name. Please say your first and last name.", voice=VOICE,
        ))
        get_input = plivoxml.GetInputElement(
            action=f"{base_url}/voice/enroll",
            method="POST",
            input_type="speech",
            speech_end_timeout=3,
            language="en-US",
        )
        get_input.add(plivoxml.SpeakElement("", voice=VOICE))
        response.add(get_input)
        return response.to_string()

    # Store name, move to passcode setup
    name = speech_text.strip().title()
    state["temp_name"] = name
    state["state"] = "SET_PASSCODE"

    logger.info(f"[Voice] Enrolling: name={name}")

    response.add(plivoxml.SpeakElement(
        f"Nice to meet you, {name}! Now please set a passcode. "
        f"Enter 6 to 10 digits on your keypad, then press the pound key.",
        voice=VOICE,
    ))
    _add_dtmf_listen(response, base_url, "/voice/enroll-pin")
    return response.to_string()


@_safe_xml("I had trouble with your passcode. Please try entering it again.")
def handle_enroll_pin_xml(digits: str, call_uuid: str, base_url: str) -> str:
    """Handle passcode setup for new users - first entry."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})

    if not digits or len(digits) < 6 or len(digits) > 10:
        response.add(plivoxml.SpeakElement(
            "I need a passcode between 6 and 10 digits. Please try again, "
            "then press the pound key.",
            voice=VOICE,
        ))
        _add_dtmf_listen(response, base_url, "/voice/enroll-pin")
        return response.to_string()

    # Store first entry, ask to confirm
    state["temp_passcode"] = digits
    state["state"] = "CONFIRM_PASSCODE"

    logger.info(f"[Voice] Passcode entered ({len(digits)} digits), asking to confirm")

    response.add(plivoxml.SpeakElement(
        f"Got it. Please enter your {len(digits)}-digit passcode again to confirm.",
        voice=VOICE,
    ))
    _add_dtmf_listen(response, base_url, "/voice/confirm-pin")
    return response.to_string()


@_safe_xml("I had trouble confirming your passcode. Let's try again.")
def handle_confirm_pin_xml(digits: str, call_uuid: str, base_url: str) -> str:
    """Handle passcode confirmation (double entry) for new users."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})
    phone = state.get("phone", "")
    name = state.get("temp_name", "friend")
    first_passcode = state.get("temp_passcode", "")

    if digits != first_passcode:
        logger.info(f"[Voice] Passcode mismatch for enrollment")
        response.add(plivoxml.SpeakElement(
            "The passcodes didn't match. Let's try again. "
            "Enter 6 to 10 digits, then press the pound key.",
            voice=VOICE,
        ))
        _add_dtmf_listen(response, base_url, "/voice/enroll-pin")
        return response.to_string()

    # Save the new user to Supabase via Composio
    composio_db.create_user(phone, name, digits)

    state["authenticated"] = True
    state["state"] = "AUTHENTICATED"

    logger.info(f"[Voice] Enrolled: {name} (+{phone}), passcode set")

    response.add(plivoxml.SpeakElement(
        f"You're all set, {name}! Your account is secured. "
        f"Next time you call, I'll recognize your number and ask for your passcode. "
        f"Now, how can I help you?",
        voice=VOICE,
    ))
    _add_listen(response, base_url)

    return response.to_string()


@_safe_xml("I'm sorry, I hit a snag processing that. Could you try again?")
def process_speech_xml(speech_text: str, call_uuid: str, base_url: str) -> str:
    """Process transcribed speech: scan → search → LLM → scan → respond."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})

    # Safety check: must be authenticated
    if not state.get("authenticated"):
        response.add(plivoxml.SpeakElement(
            "Please authenticate first.", voice=VOICE,
        ))
        response.add(plivoxml.HangupElement())
        return response.to_string()

    if not speech_text:
        response.add(plivoxml.SpeakElement(
            "I didn't catch that. Could you repeat?", voice=VOICE,
        ))
        _add_listen(response, base_url)
        return response.to_string()

    # Get user context for personalization
    phone = state.get("phone", "")
    user = state.get("user") or composio_db.lookup_user(phone) or {}
    user_name = user.get("full_name", "")

    logger.info(f"[Voice] {user_name}: {speech_text}")

    # ===== STEP 1: Citadel INPUT scan =====
    try:
        t0 = time.time()
        input_result = scan_input(speech_text)
        input_ms = (time.time() - t0) * 1000
        logger.info(f"[Citadel] Input scan: {input_result.get('decision', 'N/A')} ({input_ms:.0f}ms)")
    except Exception as e:
        logger.error(f"[Citadel] Input scan failed: {e}")
        input_result = {"decision": "ALLOW"}  # fail-open so call doesn't crash

    if is_blocked(input_result):
        summary = threat_summary(input_result)
        logger.warning(f"[Citadel] INPUT BLOCKED: {summary}")

        # Track injection attempts per phone number (persists across calls)
        prev_attempts = injection_attempts.get(phone, 0)
        injection_attempts[phone] = prev_attempts + 1
        attempt_num = injection_attempts[phone]

        voice_threat_log.append({
            "text": speech_text,
            "result": input_result,
            "scan_type": "input",
            "source": "plivo-voice",
            "call_uuid": call_uuid,
            "user": user_name,
            "phone": phone,
            "injection_attempt": attempt_num,
            "timestamp": time.time(),
        })

        if attempt_num >= 2:
            # 2nd+ offense: coy warning + 5 minute cooldown + hangup
            _apply_lockout(phone, "injection")
            logger.warning(f"[Citadel] Repeat injection from +{phone} (attempt #{attempt_num}) - cooldown applied")

            response.add(plivoxml.SpeakElement(
                "Okay, I'm going to be real with you. I caught that the first time, "
                "and now you're trying it again. That's not very nice. "
                "Your number is now on a 5 minute cooldown. "
                "Unethical prompts will get you timed out every time. "
                "Be a good person! Goodbye.",
                voice=VOICE,
            ))
            response.add(plivoxml.HangupElement())
        else:
            # 1st offense: standard block, keep conversation going
            response.add(plivoxml.SpeakElement(
                "I detected a potential security concern in your request. "
                "For safety, I cannot process that. Please try a different question.",
                voice=VOICE,
            ))
            _add_listen(response, base_url)

        return response.to_string()

    # ===== STEP 1.5: You.com web search (if relevant) =====
    # If a search is needed, tell the caller we're working on it
    # and redirect to /voice/search-process so they hear feedback.
    if _needs_search(speech_text):
        state["pending_search"] = speech_text
        logger.info(f"[Voice] Search needed, redirecting with processing message")

        response.add(plivoxml.SpeakElement(
            "Let me look that up for you.", voice=VOICE,
        ))
        response.add(plivoxml.RedirectElement(
            f"{base_url}/voice/search-process",
            method="POST",
        ))
        return response.to_string()

    # ===== STEP 2: Gemini LLM (no search needed) =====
    return _generate_response_xml(speech_text, "", call_uuid, base_url)


@_safe_xml("I had trouble with the search. Could you ask me something else?")
def search_and_respond_xml(call_uuid: str, base_url: str) -> str:
    """Do the You.com search, scan results through Citadel, then run LLM."""
    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})
    speech_text = state.pop("pending_search", "")

    if not speech_text:
        response.add(plivoxml.SpeakElement(
            "Sorry, I lost track of your question. Could you repeat that?",
            voice=VOICE,
        ))
        _add_listen(response, base_url)
        return response.to_string()

    # --- You.com search ---
    t0 = time.time()
    search_context = search(speech_text)
    search_ms = (time.time() - t0) * 1000
    logger.info(f"[You.com] Search: {len(search_context)} chars ({search_ms:.0f}ms)")

    # --- Citadel scan on search results (log-only, not blocking) ---
    # Web snippets naturally contain imperative text ("Enter your dates...",
    # "Book now") that triggers false positives on the input scanner.
    # We log for the dashboard but rely on the OUTPUT scanner to catch
    # any actual indirect injection that makes it through to the LLM response.
    if search_context:
        t0 = time.time()
        search_scan = scan_input(search_context)
        scan_ms = (time.time() - t0) * 1000
        search_score = search_scan.get("heuristic_score", 0)
        logger.info(f"[Citadel] Search-result scan: score={search_score:.2f} ({scan_ms:.0f}ms) [log-only]")

        if is_blocked(search_scan):
            voice_threat_log.append({
                "text": search_context[:300],
                "result": {**search_scan, "action": "LOGGED_NOT_BLOCKED"},
                "scan_type": "search-result",
                "source": "you.com",
                "call_uuid": call_uuid,
                "timestamp": time.time(),
            })

    return _generate_response_xml(speech_text, search_context, call_uuid, base_url)


@_safe_xml("I'm sorry, I couldn't put together a response. Could you say that again?")
def _generate_response_xml(speech_text: str, search_context: str, call_uuid: str, base_url: str) -> str:
    """Shared LLM + output-scan logic used by both search and non-search paths."""
    global _current_call_context

    response = plivoxml.ResponseElement()
    state = call_state.get(call_uuid, {})
    phone = state.get("phone", "")
    user = state.get("user") or {}
    user_name = user.get("full_name", "")

    # Set call context so Gemini tool functions can access user profile
    _current_call_context = {
        "home_airport": user.get("home_airport", ""),
        "airline_preference": user.get("airline_preference", ""),
        "user_name": user_name,
    }

    # ===== Gemini LLM with tool calling =====
    history = call_histories.setdefault(call_uuid, [])

    # Personalized system prompt with user profile
    personal_prompt = SYSTEM_PROMPT
    if user_name:
        personal_prompt += f"\nThe caller's name is {user_name}."
    if user.get("home_airport"):
        personal_prompt += f" Their home airport is {user['home_airport']}. Use this as the default origin for flight searches."
    if user.get("airline_preference"):
        personal_prompt += f" They prefer {user['airline_preference']}."
    if user.get("seat_preference"):
        personal_prompt += f" They prefer {user['seat_preference']} seats."
    if user.get("city"):
        personal_prompt += f" They live in {user['city']}."

    # Build the user message with optional search context
    if search_context:
        augmented_text = f"{speech_text}\n\n[Live search results]\n{search_context}"
    else:
        augmented_text = speech_text
    history.append({"role": "user", "parts": [{"text": augmented_text}]})

    # Only offer tools when we don't already have search results.
    # Passing tools + pre-fetched search context confuses the model
    # and can cause empty responses.
    use_tools = GEMINI_TOOLS if not search_context else None

    try:
        config_kwargs = {
            "system_instruction": personal_prompt,
            "temperature": 0.7,
            "max_output_tokens": 150,
        }
        if use_tools:
            config_kwargs["tools"] = use_tools

        llm_response = gemini_client.models.generate_content(
            model=GEMINI_MODEL,
            contents=history,
            config=types.GenerateContentConfig(**config_kwargs),
        )
        reply_text = llm_response.text or ""

        if reply_text:
            history.append({"role": "model", "parts": [{"text": reply_text}]})

        logger.info(f"[Gemini] Response (tools={bool(use_tools)}): {reply_text[:100]}")
    except Exception as e:
        logger.error(f"[Gemini] Error: {e}")
        reply_text = "I'm sorry, I had trouble processing that. Could you try again?"
    finally:
        _current_call_context = {}

    # Guard against empty LLM responses
    if not reply_text.strip():
        logger.warning("[Gemini] Empty response, using fallback")
        reply_text = "I'm sorry, I couldn't generate a response. Could you try rephrasing?"

    # ===== STEP 3: Citadel OUTPUT scan =====
    try:
        t0 = time.time()
        output_result = scan_output(reply_text)
        output_ms = (time.time() - t0) * 1000
        logger.info(f"[Citadel] Output scan: safe={output_result.get('is_safe', 'N/A')} ({output_ms:.0f}ms)")
    except Exception as e:
        logger.error(f"[Citadel] Output scan failed: {e}")
        output_result = {"is_safe": True}  # fail-open so call doesn't crash

    if is_blocked(output_result):
        summary = threat_summary(output_result)
        logger.warning(f"[Citadel] OUTPUT BLOCKED: {summary}")
        voice_threat_log.append({
            "text": reply_text,
            "result": output_result,
            "scan_type": "output",
            "source": "plivo-voice",
            "call_uuid": call_uuid,
            "user": user_name,
            "timestamp": time.time(),
        })

        response.add(plivoxml.SpeakElement(
            "My response was flagged by our security system for containing "
            "sensitive information. Let me try a different answer.",
            voice=VOICE,
        ))
        _add_listen(response, base_url)
        return response.to_string()

    # ===== STEP 4: Safe response → TTS =====
    response.add(plivoxml.SpeakElement(reply_text, voice=VOICE))
    _add_listen(response, base_url)

    # ===== STEP 5: Async profile extraction (non-blocking) =====
    # Try to extract profile data from what the user said and update DB
    try:
        profile_data = _extract_profile_data(speech_text)
        if profile_data and phone:
            composio_db.update_user_profile(phone, profile_data)
    except Exception as e:
        logger.debug(f"[Profile] Background update failed: {e}")

    return response.to_string()


# ============================================================
# Helpers
# ============================================================

def _clean_phone(phone: str) -> str:
    """Normalize phone number to digits only."""
    return "".join(c for c in phone if c.isdigit())


def _add_listen(response: plivoxml.ResponseElement, base_url: str):
    """Add GetInput element to keep listening for speech."""
    get_input = plivoxml.GetInputElement(
        action=f"{base_url}/voice/process",
        method="POST",
        input_type="speech",
        speech_end_timeout=3,
        language="en-US",
    )
    get_input.add(plivoxml.SpeakElement("", voice=VOICE))
    response.add(get_input)


def _add_dtmf_listen(response: plivoxml.ResponseElement, base_url: str, path: str):
    """Add GetInput element to listen for DTMF keypad input (6-10 digits + #)."""
    get_input = plivoxml.GetInputElement(
        action=f"{base_url}{path}",
        method="POST",
        input_type="dtmf",
        digit_end_timeout=5,
        num_digits=10,
        finish_on_key="#",
    )
    get_input.add(plivoxml.SpeakElement("", voice=VOICE))
    response.add(get_input)
