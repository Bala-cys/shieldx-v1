"""
monitor/utils/ai_engine.py
Ollama AI integration for SOC threat analysis.
Uses llama3.2:1b running locally at http://localhost:11434
"""
import json
import logging
import re

import requests

logger = logging.getLogger(__name__)

OLLAMA_URL   = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.2:1b"
TIMEOUT      = (10, 120)   # (connect, read) seconds


def get_analysis(event) -> str:
    """
    Generate a full SOC-style threat analysis for a NetworkEvent.
    Returns the analysis text, or raises an exception on failure.
    """
    prompt = _build_prompt(event)
    logger.info("[AI Engine] Generating analysis for NetworkEvent #%s (%s)", event.pk, event.attack_type)

    payload = {
        "model":       OLLAMA_MODEL,
        "prompt":      prompt,
        "stream":      False,
        "options": {
            "temperature":  0.3,
            "num_predict":  800,
        },
    }

    try:
        response = requests.post(OLLAMA_URL, json=payload, timeout=TIMEOUT)
        response.raise_for_status()
    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            "Cannot connect to Ollama at localhost:11434. "
            "Make sure Ollama is running: ollama serve"
        )
    except requests.exceptions.Timeout:
        raise RuntimeError("Ollama timed out. The model may be loading — try again in 30 seconds.")
    except requests.exceptions.HTTPError as e:
        raise RuntimeError(f"Ollama API error: {e}")

    try:
        data = response.json()
        text = data.get("response", "").strip()
    except (json.JSONDecodeError, KeyError) as e:
        raise RuntimeError(f"Failed to parse Ollama response: {e}")

    if not text:
        raise RuntimeError("Ollama returned an empty response. Check the model is loaded.")

    logger.info("[AI Engine] Analysis generated (%d chars) for event #%s", len(text), event.pk)
    return text


def _build_prompt(event) -> str:
    return (
        "You are a senior SOC (Security Operations Center) analyst.\n"
        "Analyze the following network security event and provide a structured threat report.\n\n"
        f"EVENT DETAILS:\n"
        f"  Attack Type:     {event.attack_type}\n"
        f"  Source IP:       {event.source_ip}\n"
        f"  Destination IP:  {event.destination_ip}\n"
        f"  Packet Count:    {event.packet_count}\n"
        f"  Severity:        {event.severity}\n"
        f"  Timestamp:       {event.timestamp}\n\n"
        "Write your analysis using EXACTLY these six section headers:\n\n"
        "## Attack Summary\n"
        "## Attack Mechanism\n"
        "## Potential Impact\n"
        "## Indicators of Compromise\n"
        "## Recommended Mitigation\n"
        "## Severity Assessment\n\n"
        "Each section must have 2-4 sentences of specific, actionable content.\n"
        "Do not add any text before '## Attack Summary'.\n"
        "Do not include JSON — write in plain English paragraphs only."
    )
