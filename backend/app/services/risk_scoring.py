"""Dynamic, explainable Vulnerability Risk Prioritization Engine (0-100)."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.models import (
    ExploitationEvidence,
    OrganizationAsset,
    RiskScore,
    RiskScoreHistory,
    Vulnerability,
)
from app.schemas.schemas import ScoringWeightsConfig

settings = get_settings()

# High-exposure infrastructure/perimeter product keywords for global exposure relevance
HIGH_EXPOSURE_KEYWORDS = {
    "vpn", "firewall", "gateway", "exchange", "iis", "apache", "nginx", "struts",
    "citrix", "ivanti", "fortinet", "fortios", "palo alto", "pan-os", "confluence",
    "sharepoint", "vmware", "esxi", "openssh", "openssl", "linux kernel", "windows server",
    "moveit", "cisco", "ios xe", "juniper", "sonicwall", "f5", "big-ip", "tomcat",
}


def default_weights() -> ScoringWeightsConfig:
    return ScoringWeightsConfig(
        confirmed_exploit=settings.RISK_WEIGHT_CONFIRMED_EXPLOIT,
        cisa_kev=settings.RISK_WEIGHT_CISA_KEV,
        epss=settings.RISK_WEIGHT_EPSS,
        public_poc=settings.RISK_WEIGHT_PUBLIC_POC,
        cvss=settings.RISK_WEIGHT_CVSS,
        threat_actor=settings.RISK_WEIGHT_THREAT_ACTOR,
        asset_exposure=settings.RISK_WEIGHT_ASSET_EXPOSURE,
    )


def categorize_score(score: float) -> str:
    if score >= 90.0:
        return "Critical"
    if score >= 75.0:
        return "High"
    if score >= 50.0:
        return "Medium"
    return "Low"


def _compute_global_exposure_signal(vuln: Vulnerability) -> Tuple[float, str]:
    """Estimate global internet/enterprise exposure relevance (0.0 - 1.0) from affected products."""
    if not vuln.affected_products:
        return 0.25, "No affected product metadata; baseline exposure assumed"

    matched_keywords: List[str] = []
    for prod in vuln.affected_products:
        combined = f"{prod.vendor} {prod.product}".lower()
        for kw in HIGH_EXPOSURE_KEYWORDS:
            if kw in combined and kw not in matched_keywords:
                matched_keywords.append(kw)

    if matched_keywords:
        return 1.0, f"Affects widely deployed perimeter/enterprise software ({', '.join(matched_keywords[:4])})"
    return 0.5, f"Affects {len(vuln.affected_products)} cataloged product(s)"


def match_organization_assets(db: Session, vuln: Vulnerability, organization_id: Optional[int]) -> List[OrganizationAsset]:
    """Find organization assets matching this vulnerability's affected products."""
    if not organization_id or not vuln.affected_products:
        return []

    assets = db.query(OrganizationAsset).filter(OrganizationAsset.organization_id == organization_id).all()
    if not assets:
        return []

    matches: List[OrganizationAsset] = []
    for asset in assets:
        av = asset.vendor.lower().strip()
        ap = asset.product.lower().strip()
        for prod in vuln.affected_products:
            pv = prod.vendor.lower().strip()
            pp = prod.product.lower().strip()
            if (av in pv or pv in av) and (ap in pp or pp in ap):
                matches.append(asset)
                break
    return matches


def compute_vulnerability_risk(
    vuln: Vulnerability,
    weights: Optional[ScoringWeightsConfig] = None,
    org_assets_matched: Optional[List[OrganizationAsset]] = None,
) -> Dict[str, Any]:
    """
    Calculate an explainable 0-100 risk score with factor breakdown,
    anti-double-counting safeguards, confidence level, and missing-signal tracking.
    """
    w = weights or default_weights()
    total_weight = (
        w.confirmed_exploit
        + w.cisa_kev
        + w.epss
        + w.public_poc
        + w.cvss
        + w.threat_actor
        + w.asset_exposure
    )
    norm = (100.0 / total_weight) if total_weight > 0 else 1.0

    missing_signals: List[str] = []
    evidence_list: List[ExploitationEvidence] = list(vuln.exploitation_evidence or [])

    # 1. Confirmed Active Exploitation (25%)
    non_kev_confirmed = any(
        ev.exploitation_claim == "confirmed" and ev.evidence_type != "kev"
        for ev in evidence_list
    )
    if vuln.exploitation_status == "confirmed":
        if non_kev_confirmed:
            exploit_signal = 1.0
            exploit_evidence = "Confirmed active exploitation in the wild by multiple/independent sources"
        elif vuln.cisa_kev:
            # Avoid 100% double-counting when KEV is the sole source of confirmation
            exploit_signal = 0.85
            exploit_evidence = "Active exploitation confirmed via CISA KEV (calibrated to avoid double-counting)"
        else:
            exploit_signal = 1.0
            exploit_evidence = "Confirmed active exploitation in the wild"
    elif vuln.exploitation_status == "reported":
        exploit_signal = 0.65
        exploit_evidence = "Active exploitation reported in security advisories/news (awaiting independent confirmation)"
    elif vuln.exploitation_status == "suspected":
        exploit_signal = 0.35
        exploit_evidence = "Suspected exploitation activity reported"
    elif vuln.exploitation_status == "theoretical":
        exploit_signal = 0.1
        exploit_evidence = "Theoretical exploitability only; no in-the-wild exploitation observed"
    else:
        exploit_signal = 0.0
        exploit_evidence = "No known active exploitation"

    # 2. CISA KEV Inclusion (20%)
    if vuln.cisa_kev:
        kev_signal = 1.0
        due_str = vuln.cisa_kev_due_date.strftime("%Y-%m-%d") if vuln.cisa_kev_due_date else "N/A"
        kev_evidence = f"Listed in CISA Known Exploited Vulnerabilities catalog (remediation due: {due_str})"
    else:
        kev_signal = 0.0
        kev_evidence = "Not listed in CISA KEV catalog"

    # 3. EPSS Exploitation Probability (15%)
    if vuln.epss_score is not None:
        # Non-linear curve: EPSS >= 0.70 maps near 1.0, 0.20 maps ~0.65, 0.01 maps ~0.15
        epss_val = max(0.0, min(1.0, float(vuln.epss_score)))
        if epss_val >= 0.70:
            epss_signal = 0.9 + 0.1 * ((epss_val - 0.70) / 0.30)
        elif epss_val >= 0.10:
            epss_signal = 0.45 + 0.45 * ((epss_val - 0.10) / 0.60)
        else:
            epss_signal = 0.45 * (epss_val / 0.10)
        pct_str = f"{(vuln.epss_percentile or 0) * 100:.1f}th" if vuln.epss_percentile is not None else "N/A"
        epss_evidence = f"EPSS probability {epss_val * 100:.2f}% ({pct_str} percentile)"
    else:
        epss_signal = 0.0
        epss_evidence = "EPSS score unavailable"
        missing_signals.append("EPSS probability")

    # 4. Public Exploit / PoC Availability (10%)
    if vuln.public_exploit_available:
        poc_signal = 1.0
        poc_evidence = "Public exploit or Proof-of-Concept (PoC) code is available"
    else:
        poc_signal = 0.0
        poc_evidence = "No public exploit or PoC confirmed"

    # 5. CVSS Severity (10%)
    if vuln.cvss_score is not None:
        cvss_signal = max(0.0, min(1.0, float(vuln.cvss_score) / 10.0))
        cvss_evidence = f"CVSS v3 base score {vuln.cvss_score:.1f} ({vuln.cvss_severity or 'UNKNOWN'})"
    else:
        cvss_signal = 0.0
        cvss_evidence = "CVSS score unavailable"
        missing_signals.append("CVSS base score")

    # 6. Threat Actor Activity (10%)
    actors = list(vuln.threat_actors or [])
    ransomware = (vuln.cisa_ransomware_use or "").lower() == "known"
    if actors and ransomware:
        actor_signal = 1.0
        actor_evidence = f"Attributed to threat actor(s) ({', '.join(actors[:3])}) and known ransomware campaigns"
    elif actors:
        actor_signal = 0.85
        actor_evidence = f"Associated with threat actor activity: {', '.join(actors[:4])}"
    elif ransomware:
        actor_signal = 0.85
        actor_evidence = "Known to be used in ransomware campaigns (CISA KEV)"
    else:
        actor_signal = 0.0
        actor_evidence = "No attributed threat actor or ransomware campaign"

    # 7. Asset / Product Exposure Relevance (10%)
    if org_assets_matched:
        has_internet = any(a.is_internet_facing for a in org_assets_matched)
        exposure_signal = 1.0 if has_internet else 0.8
        exposure_evidence = (
            f"Matches {len(org_assets_matched)} registered organization asset(s)"
            + (" (including internet-facing)" if has_internet else "")
        )
    else:
        exposure_signal, exposure_evidence = _compute_global_exposure_signal(vuln)

    factors = {
        "confirmed_active_exploitation": {
            "weight": round(w.confirmed_exploit * norm, 2),
            "signal": round(exploit_signal, 3),
            "contribution": round(exploit_signal * w.confirmed_exploit * norm, 2),
            "evidence": exploit_evidence,
        },
        "cisa_kev_inclusion": {
            "weight": round(w.cisa_kev * norm, 2),
            "signal": round(kev_signal, 3),
            "contribution": round(kev_signal * w.cisa_kev * norm, 2),
            "evidence": kev_evidence,
        },
        "epss_probability": {
            "weight": round(w.epss * norm, 2),
            "signal": round(epss_signal, 3),
            "contribution": round(epss_signal * w.epss * norm, 2),
            "evidence": epss_evidence,
        },
        "public_exploit_poc": {
            "weight": round(w.public_poc * norm, 2),
            "signal": round(poc_signal, 3),
            "contribution": round(poc_signal * w.public_poc * norm, 2),
            "evidence": poc_evidence,
        },
        "cvss_severity": {
            "weight": round(w.cvss * norm, 2),
            "signal": round(cvss_signal, 3),
            "contribution": round(cvss_signal * w.cvss * norm, 2),
            "evidence": cvss_evidence,
        },
        "threat_actor_activity": {
            "weight": round(w.threat_actor * norm, 2),
            "signal": round(actor_signal, 3),
            "contribution": round(actor_signal * w.threat_actor * norm, 2),
            "evidence": actor_evidence,
        },
        "asset_exposure_relevance": {
            "weight": round(w.asset_exposure * norm, 2),
            "signal": round(exposure_signal, 3),
            "contribution": round(exposure_signal * w.asset_exposure * norm, 2),
            "evidence": exposure_evidence,
        },
    }

    total_score = round(min(100.0, max(0.0, sum(f["contribution"] for f in factors.values()))), 2)
    category = categorize_score(total_score)

    # Confidence calculation based on completeness & authoritative sources
    signal_completeness = 1.0 - (len(missing_signals) / 4.0)
    if (vuln.cisa_kev or non_kev_confirmed) and len(missing_signals) == 0:
        confidence = "high"
    elif signal_completeness >= 0.75 and (len(evidence_list) > 0 or vuln.cvss_score is not None):
        confidence = "medium"
    else:
        confidence = "low"

    # Human-readable explanation
    reasons: List[str] = []
    if vuln.cisa_kev:
        reasons.append("is listed in CISA KEV")
    if vuln.exploitation_status == "confirmed":
        reasons.append("has confirmed active exploitation in the wild")
    elif vuln.exploitation_status == "reported":
        reasons.append("has reported exploitation in threat advisories")
    if vuln.epss_score is not None and vuln.epss_score >= 0.2:
        reasons.append(f"has a high EPSS score ({vuln.epss_score * 100:.1f}%)")
    if vuln.public_exploit_available:
        reasons.append("has public exploit/PoC code available")
    if actors:
        reasons.append(f"is linked to {', '.join(actors[:2])}")
    if not reasons and vuln.cvss_score is not None:
        reasons.append(f"carries a CVSS score of {vuln.cvss_score:.1f} with no confirmed active exploitation")

    explanation = f"{vuln.cve_id} scored {total_score:.1f}/100 ({category}) because it " + ", ".join(reasons) + "."
    if missing_signals:
        explanation += f" Missing intelligence: {', '.join(missing_signals)}."

    if category == "Critical":
        action = "Immediate emergency patching (within 24-48h), hunt for IOCs, and apply compensating WAF/ACL controls."
    elif category == "High":
        action = "Prioritize remediation in next expedited patch cycle (7 days); verify exposure on perimeter assets."
    elif category == "Medium":
        action = "Schedule remediation within standard SLA (30 days) and monitor for exploitation escalation."
    else:
        action = "Monitor via automated feeds; remediate during routine maintenance."

    if not vuln.patch_available:
        action += " Vendor patch not yet confirmed — deploy vendor mitigations or network isolation."

    return {
        "total_score": total_score,
        "risk_category": category,
        "confidence_level": confidence,
        "factor_breakdown": factors,
        "explanation": explanation,
        "recommended_action": action,
        "missing_signals": missing_signals,
        "weights_snapshot": w.model_dump(),
    }


def upsert_risk_score(
    db: Session,
    vuln: Vulnerability,
    weights: Optional[ScoringWeightsConfig] = None,
    reason: str = "Automated intelligence update",
) -> RiskScore:
    """Compute and persist RiskScore and append RiskScoreHistory when score changes."""
    result = compute_vulnerability_risk(vuln, weights=weights)
    now = datetime.now(timezone.utc)

    existing = db.query(RiskScore).filter(RiskScore.vulnerability_id == vuln.id).first()
    if existing:
        prev_score = existing.total_score
        score_changed = abs(prev_score - result["total_score"]) >= 0.5 or existing.risk_category != result["risk_category"]
        existing.total_score = result["total_score"]
        existing.risk_category = result["risk_category"]
        existing.confidence_level = result["confidence_level"]
        existing.factor_breakdown = result["factor_breakdown"]
        existing.explanation = result["explanation"]
        existing.recommended_action = result["recommended_action"]
        existing.missing_signals = result["missing_signals"]
        existing.weights_snapshot = result["weights_snapshot"]
        existing.calculated_at = now
        if score_changed:
            db.add(
                RiskScoreHistory(
                    vulnerability_id=vuln.id,
                    previous_score=prev_score,
                    new_score=result["total_score"],
                    risk_category=result["risk_category"],
                    change_reason=reason,
                    factor_breakdown=result["factor_breakdown"],
                    recorded_at=now,
                )
            )
        rs = existing
    else:
        rs = RiskScore(
            vulnerability_id=vuln.id,
            total_score=result["total_score"],
            risk_category=result["risk_category"],
            confidence_level=result["confidence_level"],
            factor_breakdown=result["factor_breakdown"],
            explanation=result["explanation"],
            recommended_action=result["recommended_action"],
            missing_signals=result["missing_signals"],
            weights_snapshot=result["weights_snapshot"],
            calculated_at=now,
        )
        db.add(rs)
        db.add(
            RiskScoreHistory(
                vulnerability_id=vuln.id,
                previous_score=None,
                new_score=result["total_score"],
                risk_category=result["risk_category"],
                change_reason="Initial risk score calculation",
                factor_breakdown=result["factor_breakdown"],
                recorded_at=now,
            )
        )
    db.flush()
    return rs


def recalculate_all_ranks(db: Session, weights: Optional[ScoringWeightsConfig] = None) -> int:
    """Recompute scores (if weights provided) and update global_priority_rank for all CVEs."""
    if weights is not None:
        vulns = db.query(Vulnerability).all()
        for v in vulns:
            upsert_risk_score(db, v, weights=weights, reason="Scoring weight recalibration")

    scores = db.query(RiskScore).order_by(RiskScore.total_score.desc(), RiskScore.id.asc()).all()
    for idx, rs in enumerate(scores, start=1):
        rs.global_priority_rank = idx
    db.commit()
    return len(scores)
