"""Model provider factory: Bedrock, Anthropic, OpenAI-compatible, vLLM, LiteLLM, Ollama, Demo."""

from typing import Any

DEFAULT_MODEL_IDS = {"bedrock": "global.anthropic.claude-sonnet-5", "anthropic": "claude-sonnet-5",
                     "vllm": "Qwen/Qwen3-32B", "nvidia_nim": "nvidia/nemotron-3-super-120b-a12b",
                     "openai": "gpt-5.4", "litellm": "openai/gpt-5.4", "ollama": "qwen3:32b"}


def accepts_sampling_params(model_id: str) -> bool:
    """Claude models from 4.7 on, and every request on Anthropic API version 2026-10-21 (anthropic SDK 2.x),
    reject temperature/top_p/top_k with a 400. Send them only to non-Claude models."""
    return "claude" not in (model_id or "").lower()


def _cache_config(cfg: dict):
    """Prompt caching for the providers that take cache points (Claude on Bedrock, Anthropic or LiteLLM).

    The system prompt, skill catalog and tool schemas are identical on every call an agent makes, and with
    "auto" the SDK only places cache points where the model supports them. Off when model.prompt_cache is false."""
    if cfg.get("prompt_cache") is False:
        return None
    from strands.models import CacheConfig

    return CacheConfig(strategy="auto")


def build_model(settings: dict, override: dict | None = None):
    cfg = dict(settings)
    if override:
        cfg.update({k: v for k, v in override.items() if v})
    provider = (cfg.get("provider") or "bedrock").lower()
    model_id = cfg.get("model_id") or DEFAULT_MODEL_IDS.get(provider, "")
    temperature = cfg.get("temperature") if accepts_sampling_params(model_id) else None
    max_tokens = int(cfg.get("max_tokens") or 4096)
    api_key = cfg.get("api_key") or ""
    base_url = (cfg.get("base_url") or "").rstrip("/")

    if provider == "bedrock":
        from strands.models import BedrockModel

        kwargs: dict[str, Any] = {"model_id": model_id,
                                  "region_name": cfg.get("region") or "us-east-1", "max_tokens": max_tokens}
        if temperature is not None:
            kwargs["temperature"] = float(temperature)
        if cfg.get("guardrail_id"):
            kwargs.update(guardrail_id=cfg["guardrail_id"], guardrail_version=cfg.get("guardrail_version") or "DRAFT",
                          guardrail_trace="enabled")
        if cache := _cache_config(cfg):
            kwargs["cache_config"] = cache
        return BedrockModel(**kwargs)

    params: dict[str, Any] = {"max_tokens": max_tokens}
    if temperature is not None:
        params["temperature"] = float(temperature)

    if provider == "anthropic":
        from strands.models.anthropic import AnthropicModel

        extra = {"cache_config": cache} if (cache := _cache_config(cfg)) else {}
        return AnthropicModel(client_args={"api_key": api_key}, model_id=model_id, max_tokens=max_tokens,
                              params={k: v for k, v in params.items() if k != "max_tokens"}, **extra)

    # Self-hosted and gateway models are not in the SDK's model table, so the context cap needs to be told
    # how big their window is. Ollama takes it from num_ctx below.
    window = {"context_window_limit": int(cfg["context_window"])} if cfg.get("context_window") else {}

    if provider in {"openai", "vllm", "nvidia_nim"}:
        from strands.models.openai import OpenAIModel

        client_args: dict[str, Any] = {"api_key": api_key or "EMPTY"}
        if base_url:
            client_args["base_url"] = base_url
        elif provider == "vllm":
            client_args["base_url"] = "http://vllm:8000/v1"
        elif provider == "nvidia_nim":
            client_args["base_url"] = "https://integrate.api.nvidia.com/v1"
        return OpenAIModel(client_args=client_args, model_id=model_id, params=params, **window)

    if provider == "litellm":
        from strands.models.litellm import LiteLLMModel

        client_args = {}
        if api_key:
            client_args["api_key"] = api_key
        if base_url:
            client_args["api_base"] = base_url
        extra = {"cache_config": cache} if (cache := _cache_config(cfg)) else {}
        return LiteLLMModel(client_args=client_args, model_id=model_id, params=params, **extra, **window)

    if provider == "ollama":
        from strands.models.ollama import OllamaModel

        # Ollama defaults to a 2048-token context, far too small for multi-step tool calling.
        kwargs = {"model_id": model_id, "max_tokens": max_tokens,
                  "options": {"num_ctx": int(cfg.get("context_window") or 32768)}}
        if temperature is not None:
            kwargs["temperature"] = float(temperature)
        return OllamaModel(base_url or "http://ollama:11434", **kwargs)

    if provider == "demo":
        import os

        from .demo_model import DemoModel

        lo, _, hi = os.getenv("AUTOPILOT_DEMO_LATENCY_MS", "350,1100").partition(",")
        return DemoModel(model_id=model_id or "autopilot-demo-1",
                         latency=(int(lo) / 1000, int(hi or lo) / 1000))

    raise ValueError(f"Unknown model provider '{provider}'")
