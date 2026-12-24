"""Assemble a report from recorded stage outputs without running any stages."""
from datetime import datetime, timezone

from evidence_io import read_json


def report_input(value, stage, issues):
    if stage == "probe" and value is None:
        return {}
    try:
        data = read_json(value, stage) if isinstance(value, str) else value
    except ValueError:
        issues.append(f"{stage}: malformed or ambiguous JSON")
        return {}
    if stage == "probe" and data is None:
        return {}
    if not isinstance(data, dict):
        issues.append(f"{stage}: expected a JSON object")
        return {}
    data = data.copy()
    if stage == "advisory":
        score = data.get("cvss_score")
        if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
            issues.append("advisory: invalid CVSS score")
            del data["cvss_score"]
        for field in ("affected_versions", "patched_versions"):
            values = data.get(field, [])
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                issues.append(f"advisory: invalid {field}")
                del data[field]
    if stage == "analysis" and not isinstance(data.get("vulnerability_class", ""), str):
        issues.append("analysis: invalid vulnerability class")
        del data["vulnerability_class"]
    return data


def assemble_report(deps, advisory_json, analysis_json, ssrf_probe_json):
    issues = []
    advisory = report_input(advisory_json, "advisory", issues)
    analysis = report_input(analysis_json, "analysis", issues)
    probe = report_input(ssrf_probe_json, "probe", issues)

    for stage, record in (("advisory", advisory), ("analysis", analysis), ("probe", probe)):
        if record.get("cve_id", deps.cve_id) != deps.cve_id:
            issues.append(f"{stage}: conflicting CVE ID")
            record.clear()

    cvss = advisory.get("cvss_score")
    if cvss is None:
        risk = "UNKNOWN"
    elif cvss == 0:
        risk = "NONE"
    else:
        risk = "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM" if cvss >= 4 else "LOW"

    # One-paragraph summary
    pkg   = advisory.get("package_name",  "unknown package")
    eco   = advisory.get("ecosystem",     "unknown ecosystem")
    vcls  = analysis.get("vulnerability_class", "unknown vulnerability class")
    sev = risk
    supplied = advisory.get("severity")
    if supplied and str(supplied).upper() != risk:
        issues.append("advisory: supplied severity differs from score classification")
    aff   = advisory.get("affected_versions", [])
    pat   = advisory.get("patched_versions",  [])
    probe_line = ""
    if probe.get("ran"):
        probe_line = (
            f" Live SSRF probe: vulnerable mode {probe.get('vulnerable_verdict','?')}, "
            f"patched mode {probe.get('patched_verdict','?')}."
        )

    summary = (
        f"{advisory.get('cve_id', deps.cve_id)} affects {pkg} ({eco}) with a "
        f"{sev} severity {vcls} (CVSS {cvss if cvss is not None else 'N/A'}). "
        f"Affected versions: {', '.join(aff) or 'see advisory'}. "
        f"Patched: {', '.join(pat) or 'no patched version recorded'}."
        f"{probe_line}"
    )

    # Recommendations
    recommendations: list[str] = []
    if pat:
        recommendations.append(f"Upgrade to a patched version: {', '.join(pat)}.")
    if "ssrf" in vcls.lower():
        recommendations += [
            "Validate all user-supplied URLs: resolve hostname via DNS and check "
            "the resulting IP against a private-CIDR blocklist before fetching.",
            "Restrict server egress with a firewall rule — deny outbound to "
            "169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.",
            "Enable API authentication to reduce the attack surface.",
        ]
    elif "injection" in vcls.lower():
        recommendations += [
            "Use parameterised queries / safe APIs instead of string interpolation.",
            "Apply input validation and output encoding at all trust boundaries.",
        ]
    if not recommendations:
        recommendations.append("Follow the vendor's remediation guidance in the advisory.")

    return {
        "pipeline_id":      deps.pipeline_id,
        "cve_id":           deps.cve_id,
        "generated_at":     datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "stages_completed": deps.completed,
        "stages_failed":    deps.failed,
        "advisory":         advisory  or None,
        "analysis":         analysis  or None,
        "ssrf_probe":       probe     or None,
        "overall_risk":     risk,
        "summary":          summary,
        "recommendations":  recommendations,
        "errors":           [*deps.errors, *issues],
        "elapsed_s":        deps.elapsed(),
    }
