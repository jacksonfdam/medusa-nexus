"""/v1/llm/* — config, model list, TEST MODEL. Mounted by ``mnexus.api.main`` (kept out of that file on purpose)."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from mnexus.agent.prices import price_for
from mnexus.llm.base import LlmProvider, ProviderError
from mnexus.llm.config import LlmConfig, TestStamp, load_config, save_config
from mnexus.llm.factory import make_provider
from mnexus.llm.keys import key_status, redact
from mnexus.llm.model_filter import fits_tag, recommend, system_ram_gb, usable
from mnexus.llm.probe import run_probe
from mnexus.llm.providers import PROVIDERS, URL_EDITABLE

log = logging.getLogger("mnexus.llm")
MODELS_TIMEOUT_S = 30.0
router = APIRouter(prefix="/v1/llm", tags=["llm"])

_PUT_KEYS = {"provider", "model", "base_url", "agent_enabled", "max_steps", "max_minutes", "max_tokens", "max_cost_usd",
             "confirm_third_party"}


def _workspace(request: Request) -> Path:
    return Path(request.app.state.nexus.config.workspace)


def _price_view(cfg: LlmConfig) -> dict[str, Any]:
    known = bool(cfg.model) and price_for(cfg.provider, cfg.model) is not None
    note = "price known: a cost cap can be enforced" if known else \
        "no price known for this model: only the token cap applies"
    return {"known": known, "note": note}


def _view(cfg: LlmConfig) -> dict[str, Any]:
    ram = system_ram_gb()
    return {
        "config": cfg.model_dump(mode="json"),
        "privacy_group": cfg.privacy_group(),
        "privacy": cfg.privacy_text(),
        "providers": [
            {"id": s.id, "label": s.label, "group": s.group, "privacy": s.privacy,
             "default_base_url": s.default_base_url, "url_editable": s.id in URL_EDITABLE,
             "key": key_status(s.id)}
            for s in PROVIDERS.values()
        ],
        "price": _price_view(cfg),
        "ram_gb": round(ram, 1),
        "recommendation": recommend([], ram).__dict__,
    }


def _422(e: ValidationError) -> HTTPException:
    return HTTPException(422, [{"loc": x["loc"], "msg": x["msg"]} for x in e.errors()])


@router.get("/config")
async def get_config(request: Request) -> dict[str, Any]:
    return _view(load_config(_workspace(request)))


@router.put("/config")
async def put_config(request: Request, body: dict[str, Any]) -> Any:
    ws = _workspace(request)
    cfg = load_config(ws)
    unknown = set(body) - _PUT_KEYS
    if unknown:
        raise HTTPException(422, f"unknown fields: {sorted(unknown)}")
    data = cfg.model_dump()
    new_provider = body.get("provider", cfg.provider)
    if new_provider != cfg.provider and "base_url" not in body:
        data["base_url"] = None  # a URL that belonged to another provider must not follow the switch
    data.update({k: v for k, v in body.items() if k != "confirm_third_party"})
    try:
        new = LlmConfig.model_validate(data)
    except ValidationError as e:
        raise _422(e) from None

    if not new.is_confirmed():
        if body.get("confirm_third_party") is True:
            new.confirmed_providers = [*new.confirmed_providers, new.confirmation_key()]
        else:
            return JSONResponse({"detail": "confirmation required", "privacy": new.privacy_text()}, status_code=409)

    t = new.tested
    if t and (t.provider, t.model, t.base_url) != (new.provider, new.model, new.effective_base_url()):
        new.tested = None  # a test result belongs to one provider + model + endpoint, nothing else
        new.agent_enabled = False
    if body.get("agent_enabled") is True and not new.agent_enabled:
        raise HTTPException(409, "run TEST MODEL first: the agent needs a model that passed a tool-call round trip")
    save_config(ws, new)
    return _view(new)


def _provider_for(cfg: LlmConfig, provider: str | None,
                  base_url: str | None = None) -> tuple[LlmConfig, LlmProvider | ProviderError]:
    if (provider and provider != cfg.provider) or base_url:
        data = cfg.model_dump()
        data.update(provider=provider or cfg.provider, base_url=base_url or None, tested=None, agent_enabled=False)
        try:
            cfg = LlmConfig.model_validate(data)
        except ValidationError as e:
            raise _422(e) from None
    try:
        return cfg, make_provider(cfg)
    except ProviderError as e:
        if e.status == 409:
            raise HTTPException(409, str(e)) from None
        return cfg, e


@router.get("/models")
async def get_models(request: Request, provider: str | None = None, base_url: str | None = None) -> dict[str, Any]:
    cfg, prov = _provider_for(load_config(_workspace(request)), provider, base_url)
    ram = system_ram_gb()
    models: list[Any] = []
    error: str | None = None
    if isinstance(prov, ProviderError):
        error = str(prov)
    else:
        try:
            models = await asyncio.wait_for(prov.list_models(), MODELS_TIMEOUT_S)
        except TimeoutError:
            error = f"model list timed out after {MODELS_TIMEOUT_S:g}s"
        except ProviderError as e:
            error = str(e)
        except Exception as e:  # noqa: BLE001
            log.warning("llm list_models failed: %s", type(e).__name__)
            error = f"unexpected {type(e).__name__}"
    shown = usable(models)
    return {
        "provider": cfg.provider,
        "models": [{"name": m.name, "size_bytes": m.size_bytes, "fits": fits_tag(m, ram), "tags": m.tags}
                   for m in shown],
        "hidden": len(models) - len(shown),
        "error": redact(error) if error else None,
        "recommendation": recommend(models if cfg.provider in ("ollama", "lmstudio") else [], ram).__dict__,
    }


@router.post("/test")
async def post_test(request: Request, body: dict[str, Any] | None = None) -> dict[str, Any]:
    ws = _workspace(request)
    body = body or {}
    cfg, prov = _provider_for(load_config(ws), body.get("provider"), body.get("base_url"))
    model = str(body.get("model") or cfg.model or "").strip()
    if not model:
        raise HTTPException(422, "no model to test")
    if len(model) > 200:
        raise HTTPException(422, "model name too long")
    if isinstance(prov, ProviderError):
        return {"ok": False, "provider": cfg.provider, "model": model, "latency_ms": 0, "detail": redact(str(prov))}
    res = await run_probe(prov, model, provider_id=cfg.provider)
    saved = load_config(ws)
    saved.tested = TestStamp(provider=res.provider, model=res.model, base_url=cfg.effective_base_url(),
                             ok=res.ok, at=datetime.now(UTC))
    if not (res.ok and saved.stamp_ok()):
        saved.agent_enabled = False  # a failed or foreign test must not leave the loop switched on
    save_config(ws, saved)
    return {"ok": res.ok, "provider": res.provider, "model": res.model, "latency_ms": res.latency_ms,
            "detail": res.detail}
