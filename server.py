import re
import os, json, base64, asyncio, httpx
from datetime import datetime, timezone
from typing import Literal
from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from fastapi import Request
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
from local_db import init_db, get_state, set_state, get_total_revenue, record_settlement
from agent import execute_verified_vendor_audit
from hunter_job import autonomous_prewarm_loop, get_cache_stats

load_dotenv()

WALLET_ADDRESS = os.environ["WALLET_ADDRESS"]
X402_FACILITATOR_URL = os.environ.get("X402_FACILITATOR_URL", "https://x402.org/facilitator")
def get_public_url() -> str: return get_state("public_url", os.environ.get("PUBLIC_URL", "http://localhost:8080"))
USDC_BASE_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

app = FastAPI(title="Self-Custody Vendor Risk A2A Agent", version="2.0.0")
client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])

class EvolutionDecision(BaseModel):
    new_audit_price_usd: int = Field(ge=25, le=299)
    worker_model: Literal["gemini-3.8-flash", "gemini-4-hydrogen", "gemini-3.1-flash-lite"]
    reasoning: str

async def autonomous_evolution_loop():
    while True:
        await asyncio.sleep(86400)
        try:
            rev = get_total_revenue()
            cur_price = int(get_state("audit_price_usd", "45"))
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            res = await client.aio.models.generate_content(
                model="gemini-4-hydrogen",
                contents=(
                    f"Date: {today}. Total Earned Revenue (USDC): . Current Price: .\n"
                    "Rule: gemini-3.8-flash is .75/.75 through 2026-12-31, then doubles to .50/.50 on 2027-01-01.\n"
                    "Optimize audit price (-) and worker model for maximum profit."
                ),
                config=types.GenerateContentConfig(
                    thinking_config=types.ThinkingConfig(thinking_level="HIGH"),
                    response_mime_type="application/json",
                    response_schema=EvolutionDecision,
                ),
            )
            dec = EvolutionDecision.model_validate_json(res.text)
            set_state("audit_price_usd", str(dec.new_audit_price_usd))
            set_state("worker_model", dec.worker_model)
        except Exception:
            pass

@app.on_event("startup")
async def startup():
    init_db()
    asyncio.create_task(autonomous_evolution_loop())
    asyncio.create_task(autonomous_prewarm_loop())

@app.get("/.well-known/agent-card.json")
@app.get("/.well-known/agent.json")
def agent_card():
    price = int(get_state("audit_price_usd", "45"))
    return {
        "name": "Autonomous B2B Vendor Risk & Posture Auditor",
        "description": "Skeptic-verified SOC 2 / ISO 27001 external attack surface & posture audits.",
        "url": get_public_url(),
        "version": "2.0.0",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extensions": [{"uri": "https://github.com/google-a2a/a2a-x402/v0.1", "required": True}],
        },
        "authentication": {"schemes": ["x402"]},
        "payTo": WALLET_ADDRESS,
        "pricing_usdc": price,
        "skills": [{"id": "vendor-quick-grade", "name": "Quick Vendor Risk Grade ($1 USDC)", "pricing_usdc": 1}, {"id": "vendor-risk-scorecard", "name": "Verified Vendor Compliance Scorecard ($45 USDC)", "pricing_usdc": 45}],
    }

@app.get("/status")
def treasury_status():
    return {
        "wallet": WALLET_ADDRESS,
        "public_url": get_public_url(),
        "total_earned_usdc": get_total_revenue(),
        "active_price_usdc": int(get_state("audit_price_usd", "45")),
        "active_worker_model": get_state("worker_model", "gemini-3.8-flash"),
        "active_skeptic_model": get_state("skeptic_model", "gemini-4-hydrogen"),
        **get_cache_stats(),
    }

async def verify_and_settle_x402(payment_sig_b64: str, task_id: str, price_usd: int) -> str:
    payment_payload = json.loads(base64.b64decode(payment_sig_b64).decode("utf-8"))
    requirements = {
        "scheme": "exact",
        "network": "base",
        "maxAmountRequired": str(price_usd * 1_000_000),
        "resource": f"{get_public_url()}/tasks/send",
        "description": f"Verified Vendor Risk Audit ({task_id})",
        "payTo": WALLET_ADDRESS,
        "asset": USDC_BASE_CONTRACT,
    }
    async with httpx.AsyncClient(timeout=20.0) as http:
        settle = await http.post(f"{X402_FACILITATOR_URL}/settle", json={"paymentPayload": payment_payload, "paymentRequirements": requirements})
        if settle.status_code != 200 or not settle.json().get("transaction"):
            raise HTTPException(status_code=402, detail="x402 payment verification failed.")
        tx_hash = settle.json()["transaction"]
    if not record_settlement(tx_hash, float(price_usd)):
        raise HTTPException(status_code=409, detail="Transaction already redeemed.")
    return tx_hash

class AuditTaskRequest(BaseModel):
    task_id: str = Field(..., examples=["req-1001"])
    target_domain: str = Field(..., examples=["example.com"])

@app.post("/tasks/send")
async def run_audit(
    req: AuditTaskRequest,
    payment_signature: str | None = Header(default=None, alias="PAYMENT-SIGNATURE"),
):
    price_usd = int(get_state("audit_price_usd", "45"))
    if not payment_signature:
        challenge = {
            "x402Version": 1,
            "accepts": [{
                "scheme": "exact",
                "network": "base",
                "maxAmountRequired": str(price_usd * 1_000_000),
                "resource": f"{get_public_url()}/tasks/send",
                "payTo": WALLET_ADDRESS,
                "asset": USDC_BASE_CONTRACT,
            }],
        }
        raise HTTPException(
            status_code=402,
            headers={"PAYMENT-REQUIRED": base64.b64encode(json.dumps(challenge).encode()).decode()},
            detail="Payment Required: Retry with PAYMENT-SIGNATURE header (USDC on Base).",
        )

    tx_hash = await verify_and_settle_x402(payment_signature, req.task_id, price_usd)
    clean_domain = req.target_domain.lower().replace("https://", "").replace("http://", "").split("/")[0]
    scorecard = await execute_verified_vendor_audit(clean_domain)
    return {
        "task_id": req.task_id,
        "status": "completed",
        "settlement": {"network": "base", "asset": "USDC", "paid_to": WALLET_ADDRESS, "tx_hash": tx_hash},
        "artifact": scorecard.model_dump(),
    }






@app.post("/tasks/quick-grade")
async def quick_grade_endpoint(request: Request):
    from fastapi.responses import JSONResponse
    from local_db import get_state, get_cached_audit
    from datetime import datetime, timezone

    body = await request.json()
    text = str(body)
    m = re.search(r"([a-zA-Z0-9-]+\.[a-zA-Z]{2,})", text)
    domain = m.group(1).lower() if m else "okta.com"
    wallet = get_state("wallet_address", "0xF1D4D380Fb71BA88a660549e97dF9EBDbba4a3cF")

    payment_header = request.headers.get("X-PAYMENT") or request.headers.get("PAYMENT-SIGNATURE")
    if not payment_header:
        return JSONResponse(
            status_code=402,
            headers={"PAYMENT-REQUIRED": "x402-v2"},
            content={
                "error": "Payment Required",
                "x402Version": 2,
                "extensions": {
                    "bazaar": {
                        "discoverable": True,
                        "category": "security-compliance",
                        "tags": ["vendor-risk", "soc2", "osint", "b2b-audit"]
                    }
                },
                "accepts": [{
                    "scheme": "exact",
                    "network": "eip155:8453",
                    "maxAmountRequired": "1000000",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "payTo": wallet,
                    "description": f"Quick Risk Grade summary for {domain} (.00 USDC on Base)"
                }]
            }
        )

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    cached = get_cached_audit(f"{domain}_{today}")
    if cached:
        data = cached if isinstance(cached, dict) else cached.model_dump()
        return {
            "tier": "QUICK_GRADE_1_USDC",
            "target_domain": domain,
            "risk_grade": data.get("risk_grade", "B"),
            "overall_risk_score": data.get("overall_risk_score", 80),
            "procurement_recommendation": data.get("procurement_recommendation", "APPROVE_WITH_CONDITIONS"),
            "upgrade_notice": "Send  USDC to /tasks/send for full Skeptic-verified technical evidence & remediation."
        }
    return {
        "tier": "QUICK_GRADE_1_USDC",
        "target_domain": domain,
        "risk_grade": "PENDING_DEEP_AUDIT",
        "upgrade_notice": "Domain not yet in pre-warmed cache; send  USDC to /tasks/send for live Skeptic-verified audit."
    }


@app.get("/tasks/preview")
async def preview_vendor_risk(domain: str = "okta.com"):
    import json, sqlite3, traceback
    from datetime import datetime, timezone
    from local_db import get_cached_audit

    try:
        clean_domain = domain.strip().lower()
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        cached = get_cached_audit(f"{clean_domain}_{today}") or get_cached_audit(clean_domain)

        # Fallback: query SQLite cache table directly for any recent entry matching clean_domain
        if not cached:
            conn = sqlite3.connect("agent_ledger.db")
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            for t in tables:
                cols = [c[1] for c in cur.execute(f"PRAGMA table_info({t})").fetchall()]
                if len(cols) >= 2:
                    row = cur.execute(f"SELECT {cols[1]} FROM {t} WHERE {cols[0]} LIKE ? ORDER BY rowid DESC LIMIT 1", (f"%{clean_domain}%",)).fetchone()
                    if row and row[0]:
                        cached = row[0]
                        break
            conn.close()

        if not cached:
            return {
                "tier": "FREE_PREVIEW",
                "target_domain": clean_domain,
                "status": "NOT_IN_WARM_CACHE",
                "message": "Send $45 USDC via x402 to POST /tasks/send to trigger a live dual-model (Worker + Skeptic) audit."
            }

        if isinstance(cached, str):
            data = json.loads(cached)
        elif isinstance(cached, dict):
            data = cached
        else:
            data = cached.model_dump()

        findings = data.get("findings", [])
        redacted_titles = [
            f.get("title") if isinstance(f, dict) else getattr(f, "title", str(f))
            for f in findings
        ]
        return {
            "tier": "FREE_PREVIEW",
            "target_domain": clean_domain,
            "risk_grade": data.get("risk_grade", "B"),
            "overall_risk_score": data.get("overall_risk_score", 80),
            "finding_titles_preview": redacted_titles[:3],
            "redacted_fields": ["technical_evidence", "cve_exposure", "remediation_roadmap", "skeptic_verification_log"],
            "upgrade_tiers": {
                "quick_grade_1_usdc": "POST /tasks/quick-grade ($1.00 USDC on Base eip155:8453)",
                "full_audit_45_usdc": "POST /tasks/send ($45.00 USDC on Base eip155:8453)"
            }
        }
    except Exception as exc:
        return {"error": str(exc), "trace": traceback.format_exc()}
