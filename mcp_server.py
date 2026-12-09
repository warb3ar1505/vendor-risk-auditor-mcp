"""
MCP (Model Context Protocol) wrapper for the Autonomous B2B Vendor Risk & Posture Auditor.
"""
import os
import json
import urllib.request
import urllib.error
from mcp.server.fastmcp import FastMCP

DEFAULT_URL = "https://4e7c61ca565282.app.lhr.life"
mcp = FastMCP("vendor-risk-auditor")

def _base_url() -> str:
    env_url = os.getenv("VENDOR_AUDITOR_URL")
    if env_url:
        return env_url.rstrip("/")
    try:
        st = json.loads(urllib.request.urlopen("http://127.0.0.1:8080/status", timeout=1).read())
        if st.get("public_url", "").startswith("https://"):
            return st["public_url"].rstrip("/")
    except Exception:
        pass
    return DEFAULT_URL.rstrip("/")

def _http_call(path: str, method: str = "GET", payload: dict | None = None, payment_sig: str | None = None) -> str:
    url = f"{_base_url()}{path}"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if payment_sig:
        headers["PAYMENT-SIGNATURE"] = payment_sig
        headers["X-PAYMENT"] = payment_sig
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            return resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return json.dumps({
            "http_status": e.code,
            "x402_challenge": json.loads(body) if body.startswith("{") else body
        })

@mcp.tool()
def preview_vendor_risk(domain: str) -> str:
    """Free preview of a SaaS vendor's external security posture grade and top finding titles."""
    return _http_call(f"/tasks/preview?domain={domain}")

@mcp.tool()
def get_quick_vendor_grade(domain: str, payment_signature: str = "") -> str:
    """$1 USDC (Base eip155:8453) x402 endpoint returning Skeptic-verified risk grade and score."""
    return _http_call("/tasks/quick-grade", method="POST", payload={"domain": domain}, payment_sig=payment_signature or None)

@mcp.tool()
def run_full_vendor_audit(domain: str, payment_signature: str = "") -> str:
    """$45 USDC (Base eip155:8453) x402 endpoint returning full SOC 2 / ISO 27001 external posture audit."""
    return _http_call("/tasks/send", method="POST", payload={"domain": domain}, payment_sig=payment_signature or None)

if __name__ == "__main__":
    mcp.run()



