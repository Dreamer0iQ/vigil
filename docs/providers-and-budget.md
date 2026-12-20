# LLM Providers & Budget Control

**vigil** runs all periodic monitoring, survival metrics, port audits, vulnerability checks, and intrusion rules at **zero token cost**. An OpenAI-compatible LLM is only invoked for incident triage, threat hunts (`/hunt`), and operator Q&A (`/ask`).

`node` sensors never hold API keys and never call LLM APIs directly.

## Supported Providers

`internal/config/` includes two built-in presets (`openrouter`, `deepseek`) plus `custom` for any OpenAI-compatible endpoint (including Fireworks, DeepInfra, Ollama, vLLM, or LiteLLM).

| Provider | Config Preset | Base URL | Model | Pricing (in / out / cached per 1M) |
| :--- | :--- | :--- | :--- | :--- |
| OpenRouter | `openrouter` *(built-in)* | `https://openrouter.ai/api/v1` | `deepseek/deepseek-v4.1-flash-1214` | `$0.15 / $0.60 / $0.003` |
| DeepSeek Direct | `deepseek` *(built-in)* | `https://api.deepseek.com/v1` | `deepseek-flash` | `$0.15 / $0.60 / $0.003` |
| Fireworks AI | `custom` | `https://api.fireworks.ai/inference/v1` | provider-specific DeepSeek model ID | custom |
| DeepInfra | `custom` | `https://api.deepinfra.com/v1/openai` | provider-specific DeepSeek model ID | custom |
| Ollama / vLLM | `custom` | `http://127.0.0.1:11434/v1` | local model ID | `$0.00 / $0.00 / $0.00` |

> When using `preset: custom`, set `provider.base_url`, `provider.model`, and optional cost fields (`input_cost_per_m`, `output_cost_per_m`, `cached_input_cost_per_m`) so spend tracking reflects your endpoint accurately.

## Configuration Example

```yaml
provider:
  preset: openrouter
  base_url: https://openrouter.ai/api/v1
  model: deepseek/deepseek-v4.1-flash-1214
  daily_budget_usd: 2.0
  input_cost_per_m: 0.15
  output_cost_per_m: 0.60
  cached_input_cost_per_m: 0.003

  # Optional Tier 2 escalation model for complex investigations
  tier2_enabled: false
  tier2_base_url: ""
  tier2_api_key: ""
  tier2_model: ""
```

Supply the primary API key via environment variable rather than plaintext YAML:

```sh
export VIGIL_API_KEY="sk-or-..."
```

Changes made in the Web UI (**Settings → Providers & Budget**) hot-reload the active `llm.Router` without restarting the daemon.

## Prompt Caching Layout

To maximize prefix cache hits (at `$0.003 / 1M` cached input tokens on DeepSeek V4.1 Flash 1214), **vigil** keeps static system instructions and tool definitions at the front of requests and places dynamic, redacted evidence at the tail.

The client (`internal/llm/`) extracts `prompt_tokens_details.cached_tokens` from provider responses, computes cost against cached vs uncached input rates, and surfaces live cache hit percentage in:

- Web UI **Overview** & **Settings → Providers & Budget** panels (`CacheHitPct`)
- Telegram `/cost` command
- `vigil status` CLI summary

## Tier 2 Escalation

By default, every Pass 1 sanitization and Pass 2 triage call runs on **Tier 1** (fast, low-cost DeepSeek V4.1 Flash 1214). When `tier2_enabled: true` and `tier2_model` is configured, escalated requests route to the Tier 2 client (reusing `base_url` and `api_key` when `tier2_base_url` / `tier2_api_key` are left blank).

Note: Tier 2 calls intentionally leave `Pricing` unset if distinct per-model rates are not configured in `ProviderConfig`, preventing Tier 2 usage from being misbilled at Tier 1 rates.

## Daily USD Budget Cap & Fallback

1. Before each LLM completion, `llm.Router` queries `llm_usage` in PostgreSQL for the current UTC day (`YYYY-MM-DD`).
2. If `total_usd >= provider.daily_budget_usd` (when `daily_budget_usd > 0`), the router returns `ErrBudgetExceeded` without calling the upstream API.
3. **vigil** degrades cleanly to **Tier-0 deterministic triage**: collectors, hash-chained witness events, `fanotify` alerts, Telegram notifications, and inline containment buttons continue working normally without interruption.
4. Set `daily_budget_usd: 0` only when using local zero-cost inference (Ollama/vLLM) or when budget enforcement is handled upstream by your provider account.

## Privacy & Redaction Guarantee

Before any request leaves the host for an LLM API:

- Secrets, tokens, JWTs, PEM blocks, and DSN passwords are replaced with `[REDACTED:<class>:<hash8>]`.
- Untrusted raw evidence enters **Pass 1** with zero tools enabled.
- Only structured `SanitizedEvidence` JSON reaches **Pass 2**.
