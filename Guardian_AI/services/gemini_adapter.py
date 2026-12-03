"""TCS GenAI Lab & Replaceable Enterprise AI Model Adapter with live health check and safe fallback."""

from __future__ import annotations

import os
from pathlib import Path
import ssl
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
import httpx
from pydantic import BaseModel, Field

try:
    import truststore  # Uses Windows/OS system root CA store for corporate TLS gateways
except ImportError:  # pragma: no cover
    truststore = None


_ENV_PATH = Path(__file__).resolve().parent.parent / ".env"


class TCSGenAILabConfig(BaseModel):
    """Non-secret configuration view for TCS GenAI Lab OpenAI/LiteLLM gateway."""

    base_url: str = "https://genailab.tcs.in"
    model: str = "azure/genailab-maas-gpt-4o-mini"
    api_key_configured: bool = False
    masked_key: str = "Not set"
    timeout_seconds: float = 15.0


class LLMHealthStatus(BaseModel):
    """Honest backend health check result; never assumes connectivity succeeded."""

    reachable: bool = False
    live_ready: bool = False
    status_code: Optional[int] = None
    error_type: Optional[str] = None
    message: str = ""
    endpoint_tested: str = ""
    model: str = ""


class LLMInvocationResult(BaseModel):
    """Result of an LLM invocation, with transparent fallback metadata."""

    success: bool = False
    used_fallback: bool = True
    content: str = ""
    model: str = ""
    error_type: Optional[str] = None
    fallback_reason: str = ""


class SemanticSupplement(BaseModel):
    """Validated structured output from the model adapter."""

    mode: str = "DEMO_MODE"
    live_model_used: bool = False
    model_name: str = "deterministic-synthetic-demo-v1"
    semantic_notes: str = ""
    tone_summary: str = ""
    hypothesis_observation: str = ""
    warnings: List[str] = Field(default_factory=list)


def _mask_secret(secret: str) -> str:
    if not secret:
        return "Not set"
    if len(secret) <= 8:
        return "***"
    return f"{secret[:5]}...{secret[-4:]}"


def _build_ssl_context() -> Any:
    if truststore is not None:
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    return ssl.create_default_context()


class GeminiEnterpriseAdapter:
    """
    Modular adapter supporting TCS GenAI Lab (OpenAI/LiteLLM-compatible gateway)
    with explicit health check and deterministic fallback when unavailable or over-budget.
    """

    REQUIRED_PERMISSIONS = [
        "Active TCS GenAI Lab proxy token with available budget (HTTP 200 on /v1/models & /v1/chat/completions)",
        "Approved Enterprise DLP / Data Boundary policy clearance (pre-LLM redaction enforced)",
        "Read-only authorized connector scope for approved Knowledge Base & SOP repository",
    ]

    def __init__(self, requested_mode: str = "DEMO_MODE") -> None:
        if _ENV_PATH.exists():
            load_dotenv(_ENV_PATH, override=False)
        self.requested_mode = requested_mode
        self._api_key = (
            os.getenv("TCS_GENAI_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or os.getenv("GEMINI_API_KEY")
            or ""
        ).strip()
        raw_base = (
            os.getenv("TCS_GENAI_BASE_URL")
            or os.getenv("GOOGLE_GEMINI_BASE_URL")
            or "https://genailab.tcs.in"
        ).strip().rstrip("/")
        self.base_url = raw_base
        self.model = (os.getenv("TCS_GENAI_MODEL") or "azure/genailab-maas-gpt-4o-mini").strip()

    def get_config(self) -> TCSGenAILabConfig:
        return TCSGenAILabConfig(
            base_url=self.base_url,
            model=self.model,
            api_key_configured=bool(self._api_key),
            masked_key=_mask_secret(self._api_key),
        )

    def get_status(self) -> Dict[str, Any]:
        live_configured = self.requested_mode == "ENTERPRISE_ADAPTER" and bool(self._api_key)
        return {
            "active_mode": "ENTERPRISE_ADAPTER" if live_configured else "DEMO_MODE",
            "live_credentials_detected": bool(self._api_key),
            "masked_key": _mask_secret(self._api_key),
            "base_url": self.base_url,
            "model": self.model,
            "is_simulated": not live_configured,
            "required_permissions": self.REQUIRED_PERMISSIONS,
            "note": (
                f"Configured for TCS GenAI Lab gateway ({self.base_url}, model={self.model}). Run health check to verify live budget/auth."
                if live_configured
                else "DEMO MODE ACTIVE: Running deterministic detectors and synthetic assessments unless live adapter is enabled and healthy."
            ),
        }

    def health_check(self, test_prompt: str = "Hi", timeout: float = 15.0) -> LLMHealthStatus:
        """
        Execute a real connectivity + simple invocation check against TCS GenAI Lab.
        Never assumes connectivity succeeded; reports exact HTTP/network failure if any.
        """
        endpoint = f"{self.base_url}/v1/chat/completions"
        if not self._api_key:
            return LLMHealthStatus(
                reachable=False,
                live_ready=False,
                error_type="missing_api_key",
                message="No API key configured (TCS_GENAI_API_KEY / OPENAI_API_KEY / GEMINI_API_KEY).",
                endpoint_tested=endpoint,
                model=self.model,
            )

        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": test_prompt}],
            "max_tokens": 16,
            "temperature": 0.0,
        }

        try:
            resp = httpx.post(
                endpoint,
                headers=headers,
                json=payload,
                verify=_build_ssl_context(),
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                reply = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )
                return LLMHealthStatus(
                    reachable=True,
                    live_ready=True,
                    status_code=200,
                    message=f"Connected and verified with '{test_prompt}' -> '{reply[:80]}'",
                    endpoint_tested=endpoint,
                    model=self.model,
                )

            err_type = f"http_{resp.status_code}"
            err_msg = resp.text[:240]
            try:
                err_obj = resp.json().get("error", {})
                err_type = err_obj.get("type") or err_type
                err_msg = err_obj.get("message") or err_msg
            except Exception:
                pass

            return LLMHealthStatus(
                reachable=True,
                live_ready=False,
                status_code=resp.status_code,
                error_type=err_type,
                message=err_msg,
                endpoint_tested=endpoint,
                model=self.model,
            )
        except Exception as exc:
            return LLMHealthStatus(
                reachable=False,
                live_ready=False,
                error_type=type(exc).__name__,
                message=str(exc),
                endpoint_tested=endpoint,
                model=self.model,
            )

    def invoke_chat(
        self,
        prompt: str,
        system_prompt: str = "You are a cautious enterprise governance assistant.",
        max_tokens: int = 350,
        timeout: float = 20.0,
    ) -> LLMInvocationResult:
        """Invoke TCS GenAI Lab chat completions; safely return fallback metadata on any error."""
        if not self._api_key:
            return LLMInvocationResult(
                success=False,
                used_fallback=True,
                model=self.model,
                error_type="missing_api_key",
                fallback_reason="No API key configured; using deterministic fallback.",
            )

        endpoint = f"{self.base_url}/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
            "max_tokens": max_tokens,
            "temperature": 0.1,
        }

        try:
            resp = httpx.post(
                endpoint,
                headers=headers,
                json=payload,
                verify=_build_ssl_context(),
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                content = (
                    data.get("choices", [{}])[0]
                    .get("message", {})
                    .get("content", "")
                    .strip()
                )
                return LLMInvocationResult(
                    success=True,
                    used_fallback=False,
                    content=content,
                    model=self.model,
                )

            err_type = f"http_{resp.status_code}"
            err_msg = resp.text[:240]
            try:
                err_obj = resp.json().get("error", {})
                err_type = err_obj.get("type") or err_type
                err_msg = err_obj.get("message") or err_msg
            except Exception:
                pass
            return LLMInvocationResult(
                success=False,
                used_fallback=True,
                model=self.model,
                error_type=err_type,
                fallback_reason=f"Gateway returned HTTP {resp.status_code} ({err_type}): {err_msg}",
            )
        except Exception as exc:
            return LLMInvocationResult(
                success=False,
                used_fallback=True,
                model=self.model,
                error_type=type(exc).__name__,
                fallback_reason=f"Gateway unreachable ({type(exc).__name__}): {exc}",
            )

    def analyze_semantics(
        self,
        initial_prompt: str,
        ai_response: str,
        optional_context: Optional[str] = None,
    ) -> SemanticSupplement:
        """Return validated semantic supplement; falls back safely when DEMO_MODE or gateway unavailable."""
        status = self.get_status()
        if status["is_simulated"]:
            return SemanticSupplement(
                mode="DEMO_MODE",
                live_model_used=False,
                model_name="deterministic-synthetic-demo-v1",
                semantic_notes="Simulated semantic assessment via deterministic Guardian AI heuristics.",
                tone_summary="Evaluated deterministically for empathy, urgency alignment, and blame indicators.",
                hypothesis_observation="Evaluated deterministically for premise lock-in and alternative hypotheses.",
            )

        res = self.invoke_chat(
            prompt=(
                f"Assess tone and premise bias concisely in 2 sentences.\n"
                f"Prompt: {initial_prompt[:400]}\nDraft: {ai_response[:600]}"
            ),
            max_tokens=150,
        )
        if res.success and res.content:
            return SemanticSupplement(
                mode="TCS_GENAI_LAB_LIVE",
                live_model_used=True,
                model_name=self.model,
                semantic_notes=res.content,
                tone_summary="Live model semantic assessment completed alongside deterministic rules.",
                hypothesis_observation="Live model premise check completed alongside deterministic rules.",
            )

        return SemanticSupplement(
            mode="FALLBACK_DETERMINISTIC",
            live_model_used=False,
            model_name="deterministic-fallback-v1",
            semantic_notes=f"Fell back to deterministic checks: {res.fallback_reason}",
            tone_summary="Evaluated deterministically for empathy, urgency alignment, and blame indicators.",
            hypothesis_observation="Evaluated deterministically for premise lock-in and alternative hypotheses.",
            warnings=[res.fallback_reason],
        )
