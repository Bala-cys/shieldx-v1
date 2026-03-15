"""
ShieldX Monitor — LLM Threat Explainability
============================================
Uses a local Ollama instance (llama3.2:1b) to generate human-readable
explanations for detected network threats and campaign-level patterns.

Never relies on OpenAI / Anthropic — all calls go to localhost:11434.

Strategy for llama3.2:1b (a fast, text-only model):
- Uses STREAMING mode so tokens are collected as they arrive
- Sets num_predict cap (max tokens) to prevent runaway generation
- Stops streaming as soon as the JSON closing brace is detected
- Keeps prompts concise (avoids large JSON dumps)
"""

import json
import logging
import re
import requests

logger = logging.getLogger(__name__)

OLLAMA_URL      = "http://localhost:11434/api/generate"
OLLAMA_MODEL    = "llama3.2:1b"
OLLAMA_TIMEOUT  = 30   # connect timeout (seconds)
# Max tokens the model will generate — keeps responses fast
# llama3.2:1b generates ~10-20 tok/s on CPU; 350 tokens ≈ 20-40 s worst case
OLLAMA_MAX_TOKENS = 350


# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────────────────────────────────────

def _stream_ollama(prompt: str, max_tokens: int = OLLAMA_MAX_TOKENS) -> str:
    """
    Call Ollama in streaming mode, accumulate tokens, and return the full
    response text once the model stops or a JSON object is complete.

    Using streaming instead of ``stream=False`` means we are never blocked
    waiting for the entire response — we read each chunk as it arrives and
    can stop early once we have a complete JSON object.

    Parameters
    ----------
    prompt : str
        Full prompt text.
    max_tokens : int
        Maximum number of tokens to generate (``num_predict``).

    Returns
    -------
    str
        Accumulated response text, or an empty string on failure.
    """
    logger.debug(
        "Streaming Ollama model=%s  max_tokens=%d  prompt_len=%d",
        OLLAMA_MODEL, max_tokens, len(prompt),
    )
    try:
        with requests.post(
            OLLAMA_URL,
            json={
                "model":       OLLAMA_MODEL,
                "prompt":      prompt,
                "stream":      True,
                "num_predict": max_tokens,
                # Keep temperature low for structured output
                "options": {"temperature": 0.1, "top_p": 0.9},
            },
            stream=True,
            timeout=OLLAMA_TIMEOUT,
        ) as resp:
            resp.raise_for_status()

            accumulated = ""
            open_braces = 0
            json_started = False

            for raw_line in resp.iter_lines():
                if not raw_line:
                    continue
                try:
                    chunk = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue

                token = chunk.get("response", "")
                accumulated += token

                # Track brace depth to detect complete JSON objects
                for ch in token:
                    if ch == "{":
                        open_braces += 1
                        json_started = True
                    elif ch == "}":
                        open_braces -= 1

                # Early exit: we have a complete top-level JSON object
                if json_started and open_braces == 0:
                    logger.debug("Stream: complete JSON detected, stopping early.")
                    break

                # Model signals it is done
                if chunk.get("done", False):
                    break

            logger.debug(
                "Stream complete — accumulated %d chars, brace_depth=%d",
                len(accumulated), open_braces,
            )
            return accumulated

    except requests.exceptions.Timeout:
        logger.error("Ollama streaming connect timed out (%ss)", OLLAMA_TIMEOUT)
        raise
    except requests.exceptions.ConnectionError as exc:
        logger.error("Cannot reach Ollama at %s: %s", OLLAMA_URL, exc)
        raise
    except requests.exceptions.HTTPError as exc:
        logger.error("Ollama HTTP error: %s", exc)
        raise


def _extract_json(text: str) -> dict:
    """
    Extract the first complete JSON object from free-form text.

    Parameters
    ----------
    text : str
        Raw model output (may include prose, markdown fences, etc.).

    Returns
    -------
    dict
        Parsed JSON, or empty dict if nothing parseable is found.
    """
    # Direct parse (model returns pure JSON)
    try:
        return json.loads(text.strip())
    except json.JSONDecodeError:
        pass

    # Extract first {...} block — handles markdown code fences and leading prose
    match = re.search(r'\{.*\}', text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass

    logger.warning("_extract_json: no valid JSON found (input len=%d)", len(text))
    return {}


def _call_ollama(prompt: str, max_tokens: int = OLLAMA_MAX_TOKENS) -> dict:
    """
    Send a prompt to the local Ollama API and return the parsed JSON response.

    Uses streaming mode with an early-exit on JSON completion for fast results.

    Parameters
    ----------
    prompt : str
        Full prompt text.
    max_tokens : int
        Token generation budget.

    Returns
    -------
    dict
        Parsed response dict, or an error fallback dict on failure.
    """
    try:
        response_text = _stream_ollama(prompt, max_tokens)
    except requests.exceptions.Timeout:
        return _error_response("Ollama connect timed out — is Ollama running?")
    except requests.exceptions.ConnectionError as exc:
        return _error_response(f"Cannot connect to Ollama: {exc}")
    except requests.exceptions.HTTPError as exc:
        return _error_response(f"Ollama HTTP error: {exc}")
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected error calling Ollama")
        return _error_response(f"Unexpected error: {exc}")

    if not response_text.strip():
        logger.warning("Ollama returned an empty response")
        return _error_response("Ollama returned an empty response")

    parsed = _extract_json(response_text)
    if not parsed:
        return _error_response(
            f"Could not extract JSON from model output: {response_text[:300]}"
        )

    return parsed


def _error_response(reason: str) -> dict:
    """Return a safe fallback dict when Ollama is unavailable or fails."""
    return {
        "what_happened":     "LLM analysis unavailable.",
        "why_dangerous":     "Could not reach the local AI model.",
        "attacker_goal":     "Unknown",
        "immediate_actions": ["Review logs manually", "Check Ollama is running"],
        "severity":          "UNKNOWN",
        "confidence":        0,
        "mitre_attack_id":   "",
        "mitre_attack_name": "",
        "error":             reason,
    }


def _is_error_response(result: dict) -> bool:
    """
    Return True if *result* is an error/fallback that should NOT be cached.

    Only genuine AI-generated explanations (no ``error`` key, real severity)
    should be persisted to the database.
    """
    return (
        "error" in result
        or result.get("severity", "UNKNOWN") == "UNKNOWN"
        or not result.get("what_happened", "")
    )


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def explain_threat(packet_data: dict) -> dict:
    """
    Ask Ollama to explain a single network threat in plain English.

    Parameters
    ----------
    packet_data : dict
        Detection event dict with keys: src_ip, dst_ip, attack_type,
        protocol, packet_count, action_taken, message, timestamp.

    Returns
    -------
    dict  with keys: what_happened, why_dangerous, attacker_goal,
          immediate_actions, severity, confidence, mitre_attack_id,
          mitre_attack_name — plus ``error`` on failure.
    """
    logger.info("explain_threat: attack_type=%s src_ip=%s",
                packet_data.get("attack_type"), packet_data.get("src_ip"))

    # Simplified prompt for small 1B models to prevent them returning schemas
    prompt = (
        "You are a SOC analyst. Read this network event and output a single JSON object with your analysis.\n\n"
        f"IP Source: {packet_data.get('src_ip', 'unknown')}\n"
        f"IP Dest: {packet_data.get('dst_ip', 'unknown')}\n"
        f"Attack: {packet_data.get('attack_type', 'unknown')}\n"
        f"Protocol: {packet_data.get('protocol', 'unknown')} ({packet_data.get('packet_count', 'unknown')} packets)\n"
        f"Result: {packet_data.get('action_taken', 'unknown')} - {packet_data.get('message', '')}\n\n"
        'You MUST reply with EXACTLY this JSON format filled with YOUR specific analysis:\n'
        '{\n'
        '  "what_happened": "<Describe the attack briefly>",\n'
        '  "why_dangerous": "<Why is this a threat>",\n'
        '  "attacker_goal": "<What do they want>",\n'
        '  "immediate_actions": ["<action 1>", "<action 2>", "<action 3>"],\n'
        '  "severity": "HIGH",\n'
        '  "confidence": 85,\n'
        '  "mitre_attack_id": "T1498",\n'
        '  "mitre_attack_name": "Network Denial of Service"\n'
        '}'
    )

    result = _call_ollama(prompt, max_tokens=300)
    logger.info("explain_threat result — severity=%s confidence=%s",
                result.get("severity", "?"), result.get("confidence", "?"))
    return result


def explain_campaign(threats: list) -> dict:
    """
    Ask Ollama whether a list of recent threats forms a coordinated attack.

    Parameters
    ----------
    threats : list[dict]
        Recent detection event dicts (up to 10 recommended).

    Returns
    -------
    dict  with keys: is_coordinated, campaign_type, summary, common_tactics,
          threat_actors, recommended_response, overall_severity, confidence
          — plus ``error`` on failure.
    """
    logger.info("explain_campaign: %d events", len(threats))

    # Build a compact text summary (NOT full JSON) to keep token count low
    lines = []
    for i, t in enumerate(threats[:10], 1):
        lines.append(
            f"{i}. {t.get('src_ip','?')} → {t.get('attack_type','?')} "
            f"({t.get('protocol','?')}, {t.get('packet_count','?')} pkts) "
            f"→ {t.get('action_taken','?')}"
        )
    events_text = "\n".join(lines)

    prompt = (
        "You are a security analyst. Read these recent events and output a single JSON object analyzing if they form a campaign.\n\n"
        f"EVENTS:\n{events_text}\n\n"
        'You MUST reply with EXACTLY this JSON format filled with YOUR specific analysis:\n'
        '{\n'
        '  "is_coordinated": true,\n'
        '  "campaign_type": "<e.g. Multi-vector DDoS>",\n'
        '  "summary": "<Describe the campaign>",\n'
        '  "common_tactics": ["<tactic 1>", "<tactic 2>"],\n'
        '  "threat_actors": "<Likely motivation>",\n'
        '  "recommended_response": ["<action 1>", "<action 2>", "<action 3>"],\n'
        '  "overall_severity": "HIGH",\n'
        '  "confidence": 78\n'
        '}'
    )

    result = _call_ollama(prompt, max_tokens=350)

    # Add campaign-specific defaults on error
    if "error" in result:
        result.setdefault("is_coordinated", False)
        result.setdefault("campaign_type", "Unknown")
        result.setdefault("summary", result.get("what_happened", "Analysis unavailable."))
        result.setdefault("common_tactics", [])
        result.setdefault("threat_actors", "Unknown")
        result.setdefault("recommended_response", result.get("immediate_actions", []))
        result.setdefault("overall_severity", "UNKNOWN")

    logger.info("explain_campaign result — coordinated=%s severity=%s",
                result.get("is_coordinated", "?"), result.get("overall_severity", "?"))
    return result
