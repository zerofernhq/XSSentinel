"""Rule-based confidence scoring for XSS evidence."""

from .models import BrowserValidation, Finding, Reflection, TargetIntelligence


# Contexts that can actually carry executable XSS without further sinks.
_EXECUTABLE_CONTEXTS = {
    "event-attribute",
    "active-attribute",
    "html-attribute",
    "active-html",
    "script-block",
    "javascript-response",
    "html-text",
    "raw-response",
}


def confidence_score(
    reflections: list[Reflection],
    browser: BrowserValidation | None,
    intel: TargetIntelligence | None,
    api_evidence: str = "",
    download_evidence: str = "",
    http_status: int | None = None,
) -> int:
    """Score evidence quality. High scores require strong, correlated signals.

    Browser confirmation still dominates, but weak-only reflection (raw / JSON
    without executable context) is capped so pure reflection noise stays out
    of the high-confidence band and reduces false positives.
    """
    score = 0
    has_executable_reflection = bool(
        reflections and any(item.context in _EXECUTABLE_CONTEXTS for item in reflections)
    )
    strongest = max((item.severity for item in reflections), default=0)

    if browser and browser.confirmed:
        # Confirmed execution is the strongest signal. Slightly lower if the
        # reflection context was never classified as executable (rare but
        # protects against coincidental dialogs on the page).
        score += 86 if has_executable_reflection or not reflections else 72
        if browser.taint_hits:
            score += min(18, 6 * len(browser.taint_hits))
        if browser.dom_diff:
            score += min(12, 3 * len(browser.dom_diff))
    else:
        # No browser confirmation: reflection alone cannot reach the
        # confirmed-like band. Cap contribution so REFLECTED_* stay distinct
        # from true CONFIRMED.
        if reflections:
            reflection_boost = min(38, strongest // 2)
            if not has_executable_reflection:
                reflection_boost = min(reflection_boost, 18)
            score += reflection_boost
        if api_evidence or download_evidence:
            score += 14

    if intel:
        if intel.script_analysis.data_flows:
            score += min(16, 6 * len(intel.script_analysis.data_flows))
        elif intel.script_analysis.suspicious_scripts:
            score += 6
        if intel.csp.raw and not any(
            "unsafe-inline" in issue or "unsafe-eval" in issue for issue in intel.csp.issues
        ):
            score -= 10
        if intel.waf_signals:
            score -= 5

    if http_status and 200 <= http_status < 300:
        score += 4
    elif http_status and http_status >= 400:
        score -= 12

    return max(0, min(100, score))


def finding_evidence_bundle(finding: Finding) -> dict[str, object]:
    bundle = {
        "status": finding.status,
        "method": finding.method,
        "url": finding.url,
        "http_status": finding.http_status,
        "payload": finding.payload,
        "reflections": [item.__dict__ for item in finding.reflections],
        "browser_confirmed": finding.browser_confirmed,
        "browser_evidence": finding.browser_evidence,
        "context_snippets": finding.context_snippets,
        "confidence": finding.confidence,
        "strategy": finding.strategy,
        "error": finding.error,
        "attempt_id": finding.attempt_id,
        "xti_status": finding.xti_status,
        "trace_intelligence": finding.trace_intelligence,
    }
    if finding.diagnostics:
        bundle["diagnostics"] = {
            "batch": finding.diagnostics.batch,
            "payload_index": finding.diagnostics.payload_index,
            "rejected_status_streak": finding.diagnostics.rejected_status_streak,
            "browser_checked": finding.diagnostics.browser_checked,
            "browser_reason": finding.diagnostics.browser_reason,
            "skip_reason": finding.diagnostics.skip_reason,
            "evidence": [item.__dict__ for item in finding.diagnostics.evidence],
        }
    return bundle
