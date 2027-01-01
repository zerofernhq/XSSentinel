"""Payload expansion, probing, and prioritization."""

import argparse
import functools
import html
import random
import re
import urllib.parse

from .http_client import request_url
from .models import ScanTarget
from .reflection import analyze_reflection, expected_popup_tokens
from .settings import (
    CONTEXT_PROBE_PAYLOADS,
    FORCED_SMART_PAYLOAD_POSITIONS,
    HIGH_SIGNAL_SNIPPETS,
    SMART_CONTEXT_LIMIT,
    SMART_PAYLOAD_LIMIT,
)
from .targets import build_request_target
from .utils import unique_lines
from .waf_bypass import (
    expand_with_waf_bypass,
    is_waf_present,
    order_payloads_for_waf,
    waf_mutations,
)

def payload_score(payload: str, contexts: set[str]) -> int:
    return _payload_score_cached(payload, tuple(sorted(contexts)))

@functools.lru_cache(maxsize=16384)
def _decoded_payload(payload: str) -> str:
    return html.unescape(urllib.parse.unquote_plus(payload))

@functools.lru_cache(maxsize=32768)
def _payload_score_cached(payload: str, context_key: tuple[str, ...]) -> int:
    contexts = set(context_key)
    decoded = _decoded_payload(payload).lower()
    score = 0
    if any(snippet in decoded for snippet in HIGH_SIGNAL_SNIPPETS):
        score += 30
    if expected_popup_tokens(payload):
        score += 18
    # Prefer short, practical payloads (higher real-world success rate)
    if len(payload) <= 60:
        score += 14
    elif len(payload) <= 120:
        score += 8
    elif len(payload) > 300:
        score -= 12
    if "script-block" in contexts:
        if "</script>" in decoded or re.search(r"^[\"'];", decoded):
            score += 35
        if re.search(r"\b(alert|confirm|prompt)\s*[(`]", decoded):
            score += 18
    if "html-attribute" in contexts or "active-attribute" in contexts or "event-attribute" in contexts:
        if decoded.startswith(('"', "'", "`")) or " on" in decoded or "autofocus" in decoded:
            score += 35
        if "javascript:" in decoded:
            score += 18
        if re.search(r"\bon(?:load|error|focus|toggle|click|mouseover)\s*=", decoded):
            score += 10
    if "html-text" in contexts or "raw-response" in contexts:
        if decoded.startswith("<") and any(tag in decoded for tag in ("<svg", "<img", "<details", "<iframe", "<math", "<template")):
            score += 35
        if re.search(r"<\s*(svg|img|details)\b[^>]*\bon[a-z]+\s*=", decoded):
            score += 12
    if "html-comment" in contexts:
        if "-->" in decoded or decoded.startswith("-->"):
            score += 24
    # Bonus for common WAF/Cloudflare bypass shapes (slash tags, encoded whitespace events)
    if re.search(r"<[a-z0-9]+/|%0[ad]|%09|/\s*on|on[a-z]+\s*/\*|<\s*/\s*script", decoded):
        score += 12
    if re.search(r"\bon[a-z]*[A-Z][a-zA-Z]*=", payload):  # mixed-case event handler
        score += 8
    if "%" in payload:
        score += 4
    # Penalize noisy or external-script payloads that rarely confirm cleanly
    if re.search(r"<script\s+src\s*=|//host:port|brutelogic|3334957647|document\.cookie|fetch\s*\(", decoded):
        score -= 100
    return score

def payload_mutations(payload: str) -> list[str]:
    return list(_payload_mutations_cached(payload))

@functools.lru_cache(maxsize=8192)
def _payload_mutations_cached(payload: str) -> tuple[str, ...]:
    decoded = _decoded_payload(payload)
    variants = [payload]
    if decoded != payload:
        variants.append(decoded)
    if any(ch in decoded for ch in "<>'\""):
        variants.append(urllib.parse.quote(decoded, safe=""))
        variants.append(urllib.parse.quote_plus(decoded, safe=""))
        variants.append(html.escape(decoded, quote=True))
    if "alert(1)" in decoded:
        variants.extend(
            [
                decoded.replace("alert(1)", "confirm('xss-search')"),
                decoded.replace("alert(1)", "prompt(8)"),
                decoded.replace("alert(1)", "(alert)(1)"),
                decoded.replace("alert(1)", "top['alert'](1)"),
                decoded.replace("alert(1)", "alert`1`"),
                decoded.replace("alert(1)", "window['alert'](1)"),
                decoded.replace("alert(1)", "self['alert'](1)"),
            ]
        )
    if decoded.startswith("<"):
        variants.extend(
            [
                decoded.replace("<svg ", "<svg/", 1),
                decoded.replace("<img ", "<img/", 1),
                decoded.replace("<details ", "<details/", 1),
                decoded.replace(" ", "/", 1),
                decoded.replace(" ", "%09", 1),
                decoded.replace(" ", "%0A", 1),
                decoded.replace(" ", "%0D", 1),
            ]
        )
        # Case variation on event names (helps against naive blacklists)
        for event in ("onload", "onerror", "onfocus", "ontoggle"):
            if event in decoded.lower():
                mixed = re.sub(event, event[:2] + event[2:].upper(), decoded, count=1, flags=re.I)
                if mixed != decoded:
                    variants.append(mixed)
    if not decoded.startswith(('"', "'")) and decoded.startswith("<"):
        variants.extend([f'">{decoded}', f"'>{decoded}", f"`>{decoded}"])
    # Attribute-breakout style when payload already contains an event
    if re.search(r"\bon[a-z]+\s*=", decoded, re.I) and not decoded.startswith(('"', "'")):
        variants.extend([f'"{decoded}', f"'{decoded}"])
    return tuple(unique_lines(item for item in variants if item and len(item) <= 600))

def expand_payloads(payloads: list[str], smart: bool) -> list[str]:
    if not smart:
        return unique_lines(payloads)
    expanded: list[str] = []
    for payload in payloads:
        expanded.extend(payload_mutations(payload))
    return unique_lines(expanded)

def context_probe_targets(target: ScanTarget, payload: str) -> tuple[str, str | None]:
    return build_request_target(target, payload)

def infer_target_contexts(target: ScanTarget, args: argparse.Namespace, user_agents: list[str]) -> set[str]:
    contexts: set[str] = set()
    for probe in CONTEXT_PROBE_PAYLOADS:
        test_url, test_body = context_probe_targets(target, probe)
        http_status, body, error = request_url(
            test_url,
            random.choice(user_agents),
            args.timeout,
            target.method,
            test_body,
            target.content_type,
            args.verify_https,
            args.headers,
        )
        if error and not body:
            continue
        for reflection in analyze_reflection(body, probe) if body else []:
            contexts.add(reflection.context)
        if http_status and http_status >= 500:
            contexts.add("server-error-on-probe")
        if len(contexts) >= 4:
            break
    return contexts

def prioritize_payloads(payloads: list[str], contexts: set[str], limit: int | None, waf_signals: list[str] | None = None) -> list[str]:
    ordered = order_payloads(payloads, contexts, waf_signals)
    if limit:
        return ordered[:limit]
    # When WAF is present, allow a slightly larger smart set so bypass variants run.
    limit_n = SMART_PAYLOAD_LIMIT + (24 if is_waf_present(waf_signals) else 0)
    if contexts or is_waf_present(waf_signals):
        return ordered[:limit_n]
    return ordered[:SMART_CONTEXT_LIMIT] + ordered[SMART_CONTEXT_LIMIT:limit_n]

def order_payloads(payloads: list[str], contexts: set[str], waf_signals: list[str] | None = None) -> list[str]:
    if is_waf_present(waf_signals):
        # Score normally, then force CF/WAF priority vectors to the front.
        return order_payloads_for_waf(payloads, contexts, waf_signals, payload_score)
    scored = [(payload_score(payload, contexts), index, payload) for index, payload in enumerate(payloads)]
    scored.sort(key=lambda item: (-item[0], item[1]))
    ordered = [payload for _, _, payload in scored]
    for position, payload in FORCED_SMART_PAYLOAD_POSITIONS:
        ordered = [item for item in ordered if item != payload]
        ordered.insert(max(0, position - 1), payload)
    return ordered

def prioritize_all_payloads(payloads: list[str], contexts: set[str], waf_signals: list[str] | None = None) -> list[str]:
    return order_payloads(payloads, contexts, waf_signals)

def select_payload_batches(
    payloads: list[str],
    contexts: set[str],
    limit: int | None,
    exhaustive_fallback: bool,
    waf_signals: list[str] | None = None,
) -> tuple[list[str], list[str]]:
    working = payloads
    if is_waf_present(waf_signals):
        # Expand with aggressive CF/WAF mutations before ordering.
        working = expand_with_waf_bypass(payloads, waf_signals, smart=True)
    ordered = order_payloads(working, contexts, waf_signals)
    limit_n = SMART_PAYLOAD_LIMIT + (24 if is_waf_present(waf_signals) else 0)
    if limit:
        selected_payloads = ordered[:limit]
    elif contexts or is_waf_present(waf_signals):
        selected_payloads = ordered[:limit_n]
    else:
        selected_payloads = ordered[:SMART_CONTEXT_LIMIT] + ordered[SMART_CONTEXT_LIMIT:limit_n]
    if not exhaustive_fallback:
        return selected_payloads, []
    selected_set = set(selected_payloads)
    return selected_payloads, [payload for payload in ordered if payload not in selected_set]
