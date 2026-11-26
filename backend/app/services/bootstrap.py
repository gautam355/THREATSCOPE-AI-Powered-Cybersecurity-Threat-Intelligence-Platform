"""Database initialization, default intelligence sources, admin bootstrap, and baseline sample cases."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.models import (
    AffectedProduct,
    ExploitationEvidence,
    IntelligenceSource,
    Organization,
    OrganizationAsset,
    SecurityNews,
    SystemEvent,
    User,
    Vulnerability,
    VulnerabilityReference,
)
from app.services.risk_scoring import recalculate_all_ranks, upsert_risk_score

settings = get_settings()

DEFAULT_SOURCES = [
    {
        "name": "CISA KEV Catalog",
        "slug": "cisa-kev",
        "source_type": "json_feed",
        "url": settings.CISA_KEV_URL,
        "reliability_tier": "authoritative",
        "fetch_interval_minutes": 30,
    },
    {
        "name": "NVD CVE API v2",
        "slug": "nvd-api",
        "source_type": "api",
        "url": settings.NVD_API_URL,
        "reliability_tier": "authoritative",
        "fetch_interval_minutes": 60,
    },
    {
        "name": "FIRST EPSS API",
        "slug": "first-epss",
        "source_type": "api",
        "url": settings.FIRST_EPSS_URL,
        "reliability_tier": "authoritative",
        "fetch_interval_minutes": 120,
    },
    {
        "name": "CISA Security Advisories",
        "slug": "cisa-advisories",
        "source_type": "rss",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "reliability_tier": "authoritative",
        "fetch_interval_minutes": 30,
    },
    {
        "name": "The Hacker News",
        "slug": "the-hacker-news",
        "source_type": "rss",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "reliability_tier": "high",
        "fetch_interval_minutes": 30,
    },
    {
        "name": "BleepingComputer",
        "slug": "bleepingcomputer",
        "source_type": "rss",
        "url": "https://www.bleepingcomputer.com/feed/",
        "reliability_tier": "high",
        "fetch_interval_minutes": 30,
    },
    {
        "name": "SecurityWeek",
        "slug": "securityweek",
        "source_type": "rss",
        "url": "https://www.securityweek.com/feed/",
        "reliability_tier": "high",
        "fetch_interval_minutes": 45,
    },
]


def bootstrap_database(db: Session) -> None:
    """Idempotently initialize default org, admin user, trusted sources, and baseline benchmark CVEs."""
    now = datetime.now(timezone.utc)

    # 1. Default Organization
    org = db.query(Organization).filter(Organization.name == "ThreatScope SOC").first()
    if not org:
        org = Organization(name="ThreatScope SOC", industry="Enterprise Security Operations")
        db.add(org)
        db.flush()

        # Sample org assets for demonstrating asset-aware prioritization
        db.add_all([
            OrganizationAsset(
                organization_id=org.id,
                asset_name="edge-vpn-gw-01",
                asset_type="web_app",
                vendor="Palo Alto Networks",
                product="PAN-OS",
                version="11.1.2",
                is_internet_facing=True,
                criticality="critical",
            ),
            OrganizationAsset(
                organization_id=org.id,
                asset_name="legacy-portal-app-02",
                asset_type="web_app",
                vendor="Apache",
                product="Struts",
                version="2.3.31",
                is_internet_facing=True,
                criticality="high",
            ),
        ])

    # 2. Bootstrap Admin User
    if db.query(User).count() == 0:
        db.add(
            User(
                email=settings.BOOTSTRAP_ADMIN_EMAIL,
                full_name="SOC Administrator",
                hashed_password=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
                role="admin",
                organization_id=org.id,
                is_active=True,
            )
        )

    # 3. Default Intelligence Sources
    for src_def in DEFAULT_SOURCES:
        if not db.query(IntelligenceSource).filter(IntelligenceSource.slug == src_def["slug"]).first():
            db.add(IntelligenceSource(**src_def))
    db.flush()

    # 4. Seed baseline historical/benchmark CVEs ONLY if vulnerabilities table is empty
    if db.query(Vulnerability).count() == 0:
        cisa_src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "cisa-kev").first()
        thn_src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "the-hacker-news").first()

        # Case 1: Equifax Apache Struts CVE-2017-5638 (historical benchmark)
        v1 = Vulnerability(
            cve_id="CVE-2017-5638",
            title="[Sample Benchmark] Apache Struts 2 Jakarta Multipart Parser RCE (Equifax Incident)",
            description="The Jakarta Multipart parser in Apache Struts 2 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 allows remote attackers to execute arbitrary commands via a crafted Content-Type HTTP header.",
            published_at=datetime(2017, 3, 10, tzinfo=timezone.utc),
            cvss_score=10.0,
            cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            cvss_severity="CRITICAL",
            epss_score=0.974,
            epss_percentile=0.999,
            cisa_kev=True,
            cisa_kev_date_added=datetime(2021, 11, 3, tzinfo=timezone.utc),
            exploitation_status="confirmed",
            public_exploit_available=True,
            patch_available=True,
            patch_details="Upgrade to Apache Struts 2.3.32 or 2.5.10.1+.",
            threat_actors=["APT10", "Automated Botnets"],
            cwe_ids=["CWE-20"],
            last_intelligence_update=now,
        )
        # Case 2: Moderate CVSS (7.5) BUT actively exploited in the wild + KEV (must outrank unexploited CVSS 9.8!)
        v2 = Vulnerability(
            cve_id="CVE-2024-21412",
            title="[Sample Benchmark] Microsoft Windows SmartScreen Security Feature Bypass (Actively Exploited)",
            description="Unauthenticated remote attackers can bypass Windows Defender SmartScreen protections via crafted internet shortcut files; actively exploited in Water Hydra campaigns.",
            published_at=now - timedelta(days=14),
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
            cvss_severity="HIGH",
            epss_score=0.892,
            epss_percentile=0.994,
            cisa_kev=True,
            cisa_kev_date_added=now - timedelta(days=12),
            cisa_ransomware_use="Known",
            exploitation_status="confirmed",
            public_exploit_available=True,
            patch_available=True,
            patch_details="Apply Microsoft February 2024 Patch Tuesday security updates.",
            threat_actors=["Water Hydra", "DarkCasino"],
            cwe_ids=["CWE-693"],
            last_intelligence_update=now,
        )
        # Case 3: High CVSS (9.8) with NO known active exploitation & low EPSS (should rank BELOW v2)
        v3 = Vulnerability(
            cve_id="CVE-2025-99901",
            title="[Sample Benchmark] Unexploited Theoretical Buffer Overflow in Internal SDK",
            description="Sample benchmark vulnerability with CVSS 9.8 but zero known exploitation, no KEV entry, no public PoC, and very low EPSS.",
            published_at=now - timedelta(days=5),
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_severity="CRITICAL",
            epss_score=0.008,
            epss_percentile=0.18,
            cisa_kev=False,
            exploitation_status="none",
            public_exploit_available=False,
            patch_available=True,
            patch_details="Upgrade vendor SDK to 4.2.1.",
            threat_actors=[],
            cwe_ids=["CWE-120"],
            last_intelligence_update=now,
        )
        # Case 4: PAN-OS Command Injection (matches registered org asset)
        v4 = Vulnerability(
            cve_id="CVE-2024-3400",
            title="[Sample Benchmark] Palo Alto Networks PAN-OS GlobalProtect Command Injection",
            description="A command injection vulnerability in the GlobalProtect feature of Palo Alto Networks PAN-OS software allows an unauthenticated attacker to execute arbitrary code with root privileges.",
            published_at=now - timedelta(days=20),
            cvss_score=10.0,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            cvss_severity="CRITICAL",
            epss_score=0.968,
            epss_percentile=0.998,
            cisa_kev=True,
            cisa_kev_date_added=now - timedelta(days=19),
            exploitation_status="confirmed",
            public_exploit_available=True,
            patch_available=True,
            patch_details="Apply PAN-OS hotfix 11.1.2-h3 or disable telemetry.",
            threat_actors=["UTA0218"],
            cwe_ids=["CWE-77"],
            last_intelligence_update=now,
        )

        db.add_all([v1, v2, v3, v4])
        db.flush()

        db.add_all([
            AffectedProduct(vulnerability_id=v1.id, vendor="Apache", product="Struts", version_range="2.3.5 - 2.3.31, 2.5 - 2.5.10"),
            AffectedProduct(vulnerability_id=v2.id, vendor="Microsoft", product="Windows", version_range="Windows 10/11/Server"),
            AffectedProduct(vulnerability_id=v3.id, vendor="ExampleVendor", product="InternalSDK", version_range="< 4.2.1"),
            AffectedProduct(vulnerability_id=v4.id, vendor="Palo Alto Networks", product="PAN-OS", version_range="10.2, 11.0, 11.1"),
            ExploitationEvidence(
                vulnerability_id=v1.id,
                source_name="CISA KEV",
                source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                evidence_type="kev",
                exploitation_claim="confirmed",
                confidence="high",
                summary="Mass exploitation observed globally including the 2017 Equifax breach.",
            ),
            ExploitationEvidence(
                vulnerability_id=v2.id,
                source_name="CISA KEV & Trend Micro",
                source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                evidence_type="itw_report",
                exploitation_claim="confirmed",
                confidence="high",
                summary="Confirmed active exploitation by Water Hydra APT prior to patch release.",
            ),
            ExploitationEvidence(
                vulnerability_id=v4.id,
                source_name="CISA KEV & Palo Alto PSIRT",
                source_url="https://security.paloaltonetworks.com/CVE-2024-3400",
                evidence_type="itw_report",
                exploitation_claim="confirmed",
                confidence="high",
                summary="Active exploitation against internet-facing GlobalProtect gateways.",
            ),
            VulnerabilityReference(
                vulnerability_id=v1.id,
                source_id=cisa_src.id if cisa_src else None,
                url="https://nvd.nist.gov/vuln/detail/CVE-2017-5638",
                reference_type="advisory",
                title="NVD CVE-2017-5638 Record",
            ),
            VulnerabilityReference(
                vulnerability_id=v4.id,
                source_id=thn_src.id if thn_src else None,
                url="https://security.paloaltonetworks.com/CVE-2024-3400",
                reference_type="vendor",
                title="Palo Alto Networks Security Advisory",
            ),
        ])

        if thn_src:
            bleeping_src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "bleepingcomputer").first()
            cisa_adv_src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "cisa-advisories").first()
            secweek_src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "securityweek").first()

            sample_news = [
                SecurityNews(
                    source_id=thn_src.id,
                    title="[Sample Benchmark] Active Exploitation Observed for PAN-OS GlobalProtect CVE-2024-3400",
                    url="https://example.threatscope.local/sample/panos-cve-2024-3400",
                    content_hash="sample-panos-001",
                    raw_summary="Sample benchmark intelligence item demonstrating correlation between news articles and CVE-2024-3400.",
                    ai_summary="Palo Alto Networks PAN-OS GlobalProtect (CVE-2024-3400) is under active exploitation; hotfixes are available.",
                    threat_category="zero-day",
                    risk_level="critical",
                    extracted_cves=["CVE-2024-3400"],
                    threat_actors=["UTA0218"],
                    is_general_threat_intel=False,
                    published_at=now - timedelta(hours=6),
                ),
                SecurityNews(
                    source_id=(bleeping_src or thn_src).id,
                    title="[Sample Benchmark] Water Hydra APT Exploits Windows SmartScreen Bypass (CVE-2024-21412)",
                    url="https://example.threatscope.local/sample/smartscreen-cve-2024-21412",
                    content_hash="sample-smartscreen-002",
                    raw_summary="Threat actors actively exploited CVE-2024-21412 in targeted financial sector phishing campaigns before Microsoft's Patch Tuesday fix.",
                    ai_summary="Windows SmartScreen bypass (CVE-2024-21412, CVSS 7.5) is actively exploited in the wild and listed in CISA KEV.",
                    threat_category="zero-day",
                    risk_level="critical",
                    extracted_cves=["CVE-2024-21412"],
                    threat_actors=["Water Hydra"],
                    is_general_threat_intel=False,
                    published_at=now - timedelta(days=3),
                ),
                SecurityNews(
                    source_id=(cisa_adv_src or thn_src).id,
                    title="[Sample Benchmark] CISA Urges Immediate Perimeter VPN & Edge Firewall Hardening",
                    url="https://example.threatscope.local/sample/cisa-edge-hardening",
                    content_hash="sample-cisa-edge-003",
                    raw_summary="CISA advisory highlights ongoing scanning and exploitation attempts targeting unpatched internet-facing VPN appliances and enterprise gateways.",
                    ai_summary="Federal advisory recommends auditing edge appliances, rotating credentials, and prioritizing CISA KEV patches.",
                    threat_category="advisory",
                    risk_level="high",
                    extracted_cves=[],
                    threat_actors=[],
                    is_general_threat_intel=True,
                    published_at=now - timedelta(days=5),
                ),
                SecurityNews(
                    source_id=(secweek_src or thn_src).id,
                    title="[Major Incident] Enterprise Edge Zero-Days Dominate Year's Critical Breach Reports",
                    url="https://example.threatscope.local/sample/major-edge-zerodays-year",
                    content_hash="sample-major-year-004",
                    raw_summary="Annual threat review shows perimeter appliances (PAN-OS CVE-2024-3400) and legacy web frameworks (Apache Struts CVE-2017-5638) remain top targets for initial access.",
                    ai_summary="Major year-in-review finding: unpatched perimeter gateways and known exploited CVEs drove the highest-impact enterprise intrusions.",
                    threat_category="threat-actor",
                    risk_level="critical",
                    extracted_cves=["CVE-2024-3400", "CVE-2017-5638"],
                    threat_actors=["UTA0218", "LockBit"],
                    is_general_threat_intel=False,
                    published_at=now - timedelta(days=60),
                ),
                SecurityNews(
                    source_id=(bleeping_src or thn_src).id,
                    title="[Major Incident] Ransomware Affiliates Weaponize Public PoCs Within 48 Hours of Disclosure",
                    url="https://example.threatscope.local/sample/major-ransomware-year",
                    content_hash="sample-major-year-005",
                    raw_summary="Ransomware groups increasingly bypass high-CVSS theoretical bugs in favor of weaponized PoCs and KEV-listed vulnerabilities.",
                    ai_summary="Time-to-exploitation has compressed sharply this year, making EPSS and KEV-based prioritization critical for SOC teams.",
                    threat_category="ransomware",
                    risk_level="critical",
                    extracted_cves=["CVE-2024-21412"],
                    threat_actors=["LockBit", "RansomHub"],
                    is_general_threat_intel=False,
                    published_at=now - timedelta(days=120),
                ),
            ]
            db.add_all(sample_news)

        for v in [v1, v2, v3, v4]:
            upsert_risk_score(db, v, reason="Baseline benchmark initialization")
        recalculate_all_ranks(db)

        db.add(
            SystemEvent(
                event_type="config",
                severity="info",
                actor="system",
                message="Initialized ThreatScope baseline benchmark dataset and default intelligence sources.",
            )
        )

    db.commit()
