import socket, ssl, urllib.request, httpx, dns.resolver
from typing import Dict, Any, List

def enumerate_ct_subdomains(domain: str, limit: int = 35) -> Dict[str, Any]:
    subdomains: set[str] = set()
    try:
        with httpx.Client(timeout=12.0) as client:
            resp = client.get(f"https://crt.sh/?q=%25.{domain}&output=json")
            if resp.status_code == 200:
                for entry in resp.json():
                    for name in entry.get("name_value", "").splitlines():
                        cleaned = name.strip().lower().lstrip("*.")
                        if cleaned.endswith(domain) and cleaned != domain:
                            subdomains.add(cleaned)
    except Exception as e:
        return {"domain": domain, "error": str(e), "subdomains": []}
    sorted_subs: List[str] = sorted(subdomains)
    risky = ("dev", "staging", "stage", "uat", "test", "admin", "vpn", "api", "internal", "portal")
    return {
        "domain": domain,
        "total_discovered": len(sorted_subs),
        "high_interest_subdomains": [s for s in sorted_subs if any(k in s for k in risky)][:15],
        "sample_subdomains": sorted_subs[:limit],
    }

def check_shodan_internetdb(domain: str) -> Dict[str, Any]:
    try:
        ip = socket.gethostbyname(domain)
        with httpx.Client(timeout=8.0) as client:
            r = client.get(f"https://internetdb.shodan.io/{ip}")
            if r.status_code == 200:
                return {"ip": ip, **r.json()}
    except Exception as e:
        return {"error": str(e)}
    return {"ip": None, "ports": [], "vulns": []}

def check_dns_email_security(domain: str) -> Dict[str, Any]:
    results: Dict[str, Any] = {"domain": domain, "spf": None, "dmarc": None}
    try:
        for rdata in dns.resolver.resolve(domain, "TXT"):
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=spf1"):
                results["spf"] = txt
    except Exception as e:
        results["spf_error"] = str(e)
    try:
        for rdata in dns.resolver.resolve(f"_dmarc.{domain}", "TXT"):
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=DMARC1"):
                results["dmarc"] = txt
    except Exception as e:
        results["dmarc_error"] = str(e)
    return results

def check_tls_and_headers(domain: str) -> Dict[str, Any]:
    report: Dict[str, Any] = {"domain": domain, "tls_valid": False, "headers": {}}
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5.0)
            s.connect((domain, 443))
            report["tls_valid"] = True
            report["tls_expires"] = s.getpeercert().get("notAfter")
    except Exception as e:
        report["tls_error"] = str(e)
    try:
        req = urllib.request.Request(f"https://{domain}", method="HEAD", headers={"User-Agent": "VendorRiskA2A/2.0"})
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            for h in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]:
                report["headers"][h] = resp.headers.get(h, "MISSING")
    except Exception as e:
        report["http_error"] = str(e)
    return report


# ==============================================================================
# EXPANDED ENTERPRISE VENDOR POSTURE & COMPLIANCE TOOLS (SOC 2 / ISO 27001)
# ==============================================================================
import json
import re
import ssl
import urllib.request

try:
    import dns.resolver
except ImportError:
    dns = None


def check_email_security(domain: str) -> dict:
    """Audits SPF, DMARC policy enforcement, MTA-STS, and CAA DNS hardening."""
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    findings = {
        "domain": domain,
        "spf_present": False,
        "spf_record": None,
        "dmarc_present": False,
        "dmarc_policy": "missing",
        "dmarc_record": None,
        "mta_sts_present": False,
        "caa_present": False,
        "caa_records": [],
        "risk_notes": []
    }
    if dns is None:
        findings["risk_notes"].append("dnspython not installed; skipped DNS TXT/CAA resolution.")
        return findings

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3.0

    try:
        for rdata in resolver.resolve(domain, "TXT"):
            txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
            if txt.lower().startswith("v=spf1"):
                findings["spf_present"] = True
                findings["spf_record"] = txt
                if "+all" in txt or "?all" in txt:
                    findings["risk_notes"].append("Weak SPF qualifier (+all or ?all) permits domain spoofing.")
    except Exception:
        findings["risk_notes"].append("No SPF TXT record found.")

    try:
        for rdata in resolver.resolve(f"_dmarc.{domain}", "TXT"):
            txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
            if txt.lower().startswith("v=dmarc1"):
                findings["dmarc_present"] = True
                findings["dmarc_record"] = txt
                m = re.search(r"p=(none|quarantine|reject)", txt, re.IGNORECASE)
                findings["dmarc_policy"] = m.group(1).lower() if m else "unknown"
                if findings["dmarc_policy"] == "none":
                    findings["risk_notes"].append("DMARC is in monitor-only mode (p=none); spoofing is not blocked.")
    except Exception:
        findings["risk_notes"].append("Missing _dmarc TXT record; vulnerable to brand impersonation.")

    try:
        for rdata in resolver.resolve(f"_mta-sts.{domain}", "TXT"):
            txt = "".join(s.decode("utf-8", errors="ignore") for s in rdata.strings)
            if "v=stsv1" in txt.lower():
                findings["mta_sts_present"] = True
    except Exception:
        pass

    try:
        for rdata in resolver.resolve(domain, "CAA"):
            findings["caa_present"] = True
            findings["caa_records"].append(rdata.to_text())
    except Exception:
        findings["risk_notes"].append("No CAA DNS records restricting SSL/TLS certificate issuance.")

    return findings


def enumerate_subdomains(domain: str, limit: int = 25) -> dict:
    """Queries Certificate Transparency (crt.sh) for exposed staging/dev/admin subdomains."""
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    sensitive_keywords = ("dev", "staging", "stage", "test", "uat", "admin", "internal", "vpn", "jenkins", "grafana", "kibana", "beta", "sandbox")
    subdomains = set()
    exposed_sensitive = []

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "VendorRiskAuditor/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            entries = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for entry in entries:
                for name in entry.get("name_value", "").splitlines():
                    clean = name.strip().lower().lstrip("*.")
                    if clean.endswith(domain) and clean != domain:
                        subdomains.add(clean)
    except Exception:
        # Fallback to CertSpotter CT log API when crt.sh returns 502/timeout
        try:
            cs_url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
            req = urllib.request.Request(cs_url, headers={"User-Agent": "VendorRiskAuditor/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                entries = json.loads(resp.read().decode("utf-8", errors="ignore"))
                for entry in entries:
                    for name in entry.get("dns_names", []):
                        clean = name.strip().lower().lstrip("*.")
                        if clean.endswith(domain) and clean != domain:
                            subdomains.add(clean)
        except Exception as e2:
            return {"domain": domain, "note": f"CT lookup skipped: {e2}", "total_discovered": 0, "sensitive_subdomains": []}

    sorted_subs = sorted(subdomains)
    for sub in sorted_subs:
        prefix = sub.removesuffix(f".{domain}")
        if any(k in prefix.split(".") or k in prefix for k in sensitive_keywords):
            exposed_sensitive.append(sub)

    return {
        "domain": domain,
        "total_discovered": len(sorted_subs),
        "sensitive_subdomains": exposed_sensitive[:limit],
        "sample_subdomains": sorted_subs[:limit]
    }


def discover_compliance_artifacts(domain: str) -> dict:
    """Probes security.txt, trust centers, and compliance disclosures (SOC 2, ISO 27001, HIPAA, GDPR)."""
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    ctx = ssl.create_default_context()
    probe_urls = [
        f"https://{domain}/.well-known/security.txt",
        f"https://{domain}/security",
        f"https://{domain}/trust",
        f"https://trust.{domain}",
        f"https://security.{domain}",
        f"https://{domain}/privacy"
    ]
    reachable = []
    certifications_detected = set()
    cert_patterns = {
        "SOC 2 Type II": r"soc\s*2\s*(type\s*ii|type\s*2)",
        "SOC 2": r"soc\s*2",
        "ISO 27001": r"iso[\s/-]*27001",
        "HIPAA": r"hipaa",
        "GDPR": r"gdpr",
        "PCI DSS": r"pci[\s-]*dss",
        "FedRAMP": r"fedramp"
    }

    for u in probe_urls:
        try:
            req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 VendorRiskAuditor/1.0"})
            with urllib.request.urlopen(req, timeout=3, context=ctx) as resp:
                if resp.status == 200:
                    reachable.append(u)
                    body = resp.read(65536).decode("utf-8", errors="ignore").lower()
                    for label, pat in cert_patterns.items():
                        if re.search(pat, body):
                            certifications_detected.add(label)
        except Exception:
            continue

    return {
        "domain": domain,
        "reachable_trust_endpoints": reachable,
        "security_txt_present": any("security.txt" in u for u in reachable),
        "certifications_detected": sorted(certifications_detected)
    }


def run_extended_posture_recon(domain: str) -> dict:
    """Runs all expanded B2B vendor security posture checks in one structured payload."""
    return {
        "email_and_dns_hardening": check_email_security(domain),
        "attack_surface_subdomains": enumerate_subdomains(domain),
        "compliance_and_trust_artifacts": discover_compliance_artifacts(domain)
    }
