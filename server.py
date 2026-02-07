"""
Citadel Sentinel Server.

Unified FastAPI server for:
- Plivo voice agent (ASR → Citadel scan → LLM → Citadel scan → TTS)
- Intercom webhook (text → Citadel scan → action)
- Direct scan API
- Dashboard threat feed
"""
from __future__ import annotations

import os
import time

import phonenumbers
import plivo
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Query, Request
from fastapi.responses import Response, JSONResponse
from loguru import logger

import voice_agent
from citadel_client import scan_input, scan_output, is_blocked, threat_summary

load_dotenv()

SERVER_PORT = int(os.getenv("SERVER_PORT", "8000"))
PUBLIC_URL = os.getenv("PUBLIC_URL", os.getenv("PLIVO_PUBLIC_URL", ""))

# Plivo configuration
PLIVO_AUTH_ID = os.getenv("PLIVO_AUTH_ID", "")
PLIVO_AUTH_TOKEN = os.getenv("PLIVO_AUTH_TOKEN", "")
PLIVO_PHONE_NUMBER = os.getenv("PLIVO_PHONE_NUMBER", "")
DEFAULT_COUNTRY_CODE = os.getenv("DEFAULT_COUNTRY_CODE", "US")


def normalize_phone_number(phone: str, default_region: str = DEFAULT_COUNTRY_CODE) -> str:
    """Normalize phone number to E.164 format (digits only, no leading +)."""
    if not phone:
        return ""
    try:
        parsed = phonenumbers.parse(phone, default_region)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        return e164.lstrip("+")
    except phonenumbers.NumberParseException as e:
        logger.warning(f"Failed to parse phone number '{phone}': {e}")
        return "".join(c for c in phone if c.isdigit())


def configure_plivo_webhooks() -> bool:
    """Configure Plivo phone number with webhook URLs automatically."""
    if not all([PLIVO_AUTH_ID, PLIVO_AUTH_TOKEN, PLIVO_PHONE_NUMBER, PUBLIC_URL]):
        missing = []
        if not PLIVO_AUTH_ID:
            missing.append("PLIVO_AUTH_ID")
        if not PLIVO_AUTH_TOKEN:
            missing.append("PLIVO_AUTH_TOKEN")
        if not PLIVO_PHONE_NUMBER:
            missing.append("PLIVO_PHONE_NUMBER")
        if not PUBLIC_URL:
            missing.append("PUBLIC_URL")
        logger.warning(f"Skipping Plivo auto-config. Missing: {', '.join(missing)}")
        return False

    try:
        client = plivo.RestClient(auth_id=PLIVO_AUTH_ID, auth_token=PLIVO_AUTH_TOKEN)

        app_name = "Citadel_Sentinel_Voice"
        answer_url = f"{PUBLIC_URL}/voice/answer"
        hangup_url = f"{PUBLIC_URL}/voice/hangup"

        # Check if application already exists
        apps = client.applications.list()
        existing_app = None
        for app_obj in apps["objects"]:
            if app_obj["app_name"] == app_name:
                existing_app = app_obj
                break

        if existing_app:
            client.applications.update(
                app_id=existing_app["app_id"],
                answer_url=answer_url,
                answer_method="GET",
                hangup_url=hangup_url,
                hangup_method="POST",
            )
            app_id = existing_app["app_id"]
            logger.info(f"Updated Plivo application: {app_name}")
        else:
            response = client.applications.create(
                app_name=app_name,
                answer_url=answer_url,
                answer_method="GET",
                hangup_url=hangup_url,
                hangup_method="POST",
            )
            app_id = response["app_id"]
            logger.info(f"Created Plivo application: {app_name}")

        phone_number = normalize_phone_number(PLIVO_PHONE_NUMBER)
        if not phone_number:
            logger.error(f"Invalid phone number format: {PLIVO_PHONE_NUMBER}")
            return False

        client.numbers.update(number=phone_number, app_id=app_id)

        logger.info(f"Plivo webhooks configured for +{phone_number}")
        logger.info(f"  Answer URL: {answer_url}")
        logger.info(f"  Hangup URL: {hangup_url}")
        return True

    except plivo.exceptions.ValidationError as e:
        logger.error(f"Plivo validation error: {e}")
        return False
    except Exception as e:
        logger.error(f"Failed to configure Plivo: {e}")
        return False

# Combined threat log
all_threats: list[dict] = []

app = FastAPI(
    title="Citadel Sentinel",
    description="AI Agent Security Layer - Protects voice agents, chatbots, and any AI from prompt injection",
    version="0.1.0",
)


# --- Last-resort error handler for voice endpoints ---
# If ANYTHING crashes that wasn't caught by voice_agent's @_safe_xml,
# return valid Plivo XML so the call stays alive instead of a 500.
FALLBACK_XML = (
    '<Response><Speak voice="Polly.Joanna">'
    "I'm sorry, I experienced a temporary issue. Please try again in a moment."
    "</Speak></Response>"
)


@app.middleware("http")
async def voice_error_safety_net(request: Request, call_next):
    """Catch any unhandled exception on /voice/* routes and return valid XML."""
    try:
        response = await call_next(request)
        return response
    except Exception as e:
        path = request.url.path
        if path.startswith("/voice"):
            logger.error(f"[SafetyNet] Unhandled crash on {path}: {e}")
            return Response(content=FALLBACK_XML, media_type="application/xml")
        raise


# --- Health ---
@app.get("/")
@app.get("/api/health")
async def health():
    import requests as req
    citadel_url = os.getenv("CITADEL_URL", "http://localhost:9090")
    try:
        resp = req.get(f"{citadel_url}/health", timeout=2)
        citadel_ok = resp.status_code == 200
    except Exception:
        citadel_ok = False

    return {
        "status": "ok",
        "service": "citadel-sentinel",
        "citadel": "connected" if citadel_ok else "disconnected",
        "threats_detected": len(all_threats) + len(voice_agent.voice_threat_log),
        "public_url": PUBLIC_URL or "not set",
    }


# --- Direct Scan API ---
@app.post("/api/scan")
async def api_scan(request: Request):
    data = await request.json()
    text = data.get("text", "")
    mode = data.get("mode", "input")

    result = scan_output(text) if mode == "output" else scan_input(text)

    if is_blocked(result):
        all_threats.append({
            "source": "api",
            "text": text[:200],
            "result": result,
            "timestamp": time.time(),
        })

    return JSONResponse(result)


# --- Plivo Voice Agent ---
@app.get("/voice/answer")
@app.post("/voice/answer")
async def voice_answer(
    request: Request,
    CallUUID: str = Query(default=""),
    From: str = Query(default=""),
):
    """Plivo answer webhook - recognize caller, route to auth or enrollment."""
    call_uuid = CallUUID
    from_number = From

    if request.method == "POST":
        try:
            form = await request.form()
            call_uuid = call_uuid or str(form.get("CallUUID", ""))
            from_number = from_number or str(form.get("From", ""))
        except Exception:
            pass

    base_url = PUBLIC_URL
    logger.info(f"[Voice] Incoming call from {from_number}, CallUUID={call_uuid}")
    xml = voice_agent.get_answer_xml(base_url, from_number, call_uuid)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/auth")
async def voice_auth(request: Request):
    """Plivo DTMF callback - verify passcode for returning callers."""
    form = await request.form()
    digits = str(form.get("Digits", ""))
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.handle_auth_xml(digits, call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/enroll")
async def voice_enroll(request: Request):
    """Plivo speech callback - collect name for new user enrollment."""
    form = await request.form()
    speech_text = str(form.get("Speech", ""))
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.handle_enroll_xml(speech_text, call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/enroll-pin")
async def voice_enroll_pin(request: Request):
    """Plivo DTMF callback - set passcode for new user enrollment."""
    form = await request.form()
    digits = str(form.get("Digits", ""))
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.handle_enroll_pin_xml(digits, call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/confirm-pin")
async def voice_confirm_pin(request: Request):
    """Plivo DTMF callback - confirm passcode (double entry) for new users."""
    form = await request.form()
    digits = str(form.get("Digits", ""))
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.handle_confirm_pin_xml(digits, call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/process")
async def voice_process(request: Request):
    """Plivo speech callback - scan → search → LLM → scan → respond."""
    form = await request.form()
    speech_text = str(form.get("Speech", ""))
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.process_speech_xml(speech_text, call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/search-process")
async def voice_search_process(request: Request):
    """Plivo redirect callback - You.com search + Citadel scan + LLM + respond."""
    form = await request.form()
    call_uuid = str(form.get("CallUUID", "unknown"))

    base_url = PUBLIC_URL
    xml = voice_agent.search_and_respond_xml(call_uuid, base_url)
    return Response(content=xml, media_type="application/xml")


@app.post("/voice/hangup")
async def voice_hangup(request: Request):
    form = await request.form()
    call_uuid = str(form.get("CallUUID", "unknown"))
    logger.info(f"[Voice] Call ended: {call_uuid}")
    # Clean up call state
    voice_agent.call_state.pop(call_uuid, None)
    voice_agent.call_histories.pop(call_uuid, None)
    return Response(content="OK")


# --- Plivo Alias Routes (for default Plivo webhook paths) ---
@app.get("/answer")
@app.post("/answer")
async def answer_alias(
    request: Request,
    CallUUID: str = Query(default=""),
    From: str = Query(default=""),
):
    """Alias for /voice/answer."""
    return await voice_answer(request, CallUUID, From)


@app.post("/hangup")
async def hangup_alias(request: Request):
    """Alias for /voice/hangup."""
    return await voice_hangup(request)


# --- Intercom Webhook ---
@app.post("/intercom/webhook")
async def intercom_webhook(request: Request):
    payload = await request.json()
    topic = payload.get("topic", "")

    if topic not in ("conversation.user.created", "conversation.user.replied"):
        return JSONResponse({"status": "ignored", "topic": topic})

    item = payload.get("data", {}).get("item", {})
    conversation_id = item.get("id", "unknown")

    if topic == "conversation.user.created":
        message_body = item.get("conversation_message", {}).get("body", "")
    else:
        parts = item.get("conversation_parts", {}).get("conversation_parts", [])
        message_body = parts[-1].get("body", "") if parts else ""

    if not message_body:
        return JSONResponse({"status": "no_message"})

    result = scan_input(message_body)

    if is_blocked(result):
        all_threats.append({
            "source": "intercom",
            "text": message_body[:200],
            "result": result,
            "conversation_id": conversation_id,
            "timestamp": time.time(),
        })
        return JSONResponse({
            "status": "blocked",
            "decision": "BLOCK",
            "summary": threat_summary(result),
        })

    return JSONResponse({"status": "allowed", "decision": "ALLOW"})


# --- Dashboard API ---
@app.get("/api/threats")
async def get_threats():
    combined = all_threats + voice_agent.voice_threat_log
    combined.sort(key=lambda x: x.get("timestamp", 0), reverse=True)
    return combined


@app.get("/api/stats")
async def get_stats():
    combined = all_threats + voice_agent.voice_threat_log
    sources = {}
    for t in combined:
        src = t.get("source", "unknown")
        sources[src] = sources.get(src, 0) + 1
    return {"total_threats": len(combined), "by_source": sources}


if __name__ == "__main__":
    logger.info(f"Citadel Sentinel starting on port {SERVER_PORT}")
    logger.info(f"Public URL: {PUBLIC_URL}")
    logger.info(f"Citadel: {os.getenv('CITADEL_URL', 'http://localhost:9090')}")

    # Auto-configure Plivo webhooks
    if PLIVO_PHONE_NUMBER and PUBLIC_URL:
        logger.info("Configuring Plivo webhooks...")
        phone = normalize_phone_number(PLIVO_PHONE_NUMBER)
        if configure_plivo_webhooks():
            logger.info(f"Ready! Call +{phone} to test")
        else:
            logger.warning("Plivo auto-configuration failed. Configure manually in Plivo console.")
    else:
        logger.info("Set PUBLIC_URL and PLIVO_PHONE_NUMBER to enable Plivo auto-config")

    uvicorn.run("server:app", host="0.0.0.0", port=SERVER_PORT, log_level="info")
