# LLM Providers & Budget Control

**vigil** runs all periodic monitoring, survival metrics, port audits, vulnerability checks, and intrusion rules at **zero token cost**. An OpenAI-compatible LLM is only invoked for incident triage, threat hunts (`/hunt`), and operator Q&A (`/ask`).

`node` sensors never hold API keys and never call LLM APIs directly.

## Supported Providers

`internal/config/` includes hosted presets (`openrouter`, `deepseek`, `opencode`), keyless local inference presets (`ollama`, `vllm`, `lmstudio`, `local`), plus `custom` for any OpenAI-compatible endpoint (such as Fireworks, DeepInfra, or LiteLLM).

| Provider | Config Preset | Base URL | Default Model | Pricing (in / out / cached per 1M) | API Key Required |
| :--- | :--- | :--- | :--- | :--- | :--- |
| OpenRouter | `openrouter` *(built-in)* | `https://openrouter.ai/api/v1` | `deepseek/deepseek-v4.1-flash-1214` | `$0.15 / $0.60 / $0.003` | Yes (`VIGIL_API_KEY`) |
| DeepSeek Direct | `deepseek` *(built-in)* | `https://api.deepseek.com/v1` | `deepseek-flash` | `$0.15 / $0.60 / $0.003` | Yes (`VIGIL_API_KEY`) |
| OpenCode Zen | `opencode` *(built-in)* | `https://opencode.ai/zen/go/v1` | `deepseek-v4.1-flash-fast` | `$0.15 / $0.60 / $0.003` | Yes (`VIGIL_API_KEY`) |
| Ollama | `ollama` *(built-in local)* | `http://127.0.0.1:11434/v1` | `qwen2.5:7b` | `$0.00 / $0.00 / $0.00` | No (keyless) |
| vLLM | `vllm` *(built-in local)* | `http://127.0.0.1:8000/v1` | `default` | `$0.00 / $0.00 / $0.00` | No (keyless) |
| LM Studio | `lmstudio` *(built-in local)* | `http://127.0.0.1:1234/v1` | `local-model` | `$0.00 / $0.00 / $0.00` | No (keyless) |
| Generic Local | `local` *(built-in local)* | `http://127.0.0.1:8080/v1` | `local-model` | `$0.00 / $0.00 / $0.00` | No (keyless) |
| Fireworks / DeepInfra / LiteLLM | `custom` | provider OpenAI-compatible `/v1` URL | provider model ID | custom | Depends on endpoint |

> When using keyless local presets (`ollama`, `vllm`, `lmstudio`, `local`), leave `api_key` empty — **vigil** sends OpenAI-compatible requests to loopback/local endpoints without requiring `VIGIL_API_KEY`. When using `preset: custom`, set `provider.base_url`, `provider.model`, and optional cost fields (`input_cost_per_m`, `output_cost_per_m`, `cached_input_cost_per_m`) so spend tracking reflects your endpoint accurately.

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
  tier2_preset: ""
  tier2_base_url: ""
  tier2_api_key: ""
  tier2_model: ""
  tier2_input_cost_per_m: 0.0
  tier2_output_cost_per_m: 0.0
  tier2_cached_input_cost_per_m: 0.0

  # Optional automatic failover provider when primary returns transient/5xx/rate-limit errors
  fallback_preset: ""
  fallback_base_url: ""
  fallback_model: ""
  fallback_api_key: ""
```

Supply API keys via environment variables rather than plaintext YAML:

```sh
export VIGIL_API_KEY="sk-or-..."
export VIGIL_FALLBACK_API_KEY="sk-..."   # optional, for fallback_preset / fallback_base_url
```

Changes made in the Web UI (**Settings → Providers & Budget**) hot-reload the active `llm.Router` without restarting the daemon.

## Prompt Caching Layout

To maximize prefix cache hits (at `$0.003 / 1M` cached input tokens on DeepSeek V4.1 Flash 1214), **vigil** keeps static system instructions and tool definitions at the front of requests and places dynamic, redacted evidence at the tail.

The client (`internal/llm/`) extracts `prompt_tokens_details.cached_tokens` from provider responses, computes cost against cached vs uncached input rates, and surfaces live cache hit percentage in:

- Web UI **Overview** & **Settings → Providers & Budget** panels (`CacheHitPct`)
- Telegram `/cost` command
- `vigil status` CLI summary

## Tier 2 Escalation & Per-Tier Pricing

By default, every Pass 1 sanitization and Pass 2 triage call runs on **Tier 1** (fast, low-cost DeepSeek V4.1 Flash 1214). When `tier2_enabled: true` and `tier2_model` is configured, escalated requests route to the Tier 2 client (reusing `base_url` and `api_key` when `tier2_base_url` / `tier2_api_key` are left blank).

Configure `tier2_input_cost_per_m`, `tier2_output_cost_per_m`, and optionally `tier2_cached_input_cost_per_m` so Tier 2 escalations are billed accurately against `daily_budget_usd`. If those Tier 2 cost fields are left unset (`0`), commercial Tier 2 endpoints use model-aware defaults with a conservative `$3 / $15` per 1M token (input / output) fallback rather than cheap Tier 1 flash rates, while loopback/local presets (`tier2_preset: ollama|vllm|lmstudio|local`, inherited local `preset`, or loopback `tier2_base_url`) default to `$0`.

## Failover Provider (`fallback_*`)

To survive upstream API outages or rate limits, configure a secondary OpenAI-compatible provider via `fallback_preset` (any built-in preset, including keyless local presets like `ollama`) or explicit `fallback_base_url` + `fallback_model` (and `VIGIL_FALLBACK_API_KEY` or `fallback_api_key` when authentication is required):

```yaml
provider:
  preset: openrouter
  fallback_preset: deepseek      # or "ollama" for keyless local failover
  fallback_base_url: ""          # optional override; auto-filled from fallback_preset
  fallback_model: ""             # optional override; auto-filled from fallback_preset
  fallback_api_key: ""           # prefer VIGIL_FALLBACK_API_KEY env var
```

When primary calls fail after retries, `llm.Router` automatically fails over to the configured fallback endpoint (still enforcing `daily_budget_usd` and secret redaction).

## Daily USD Budget Cap & Tier-0 Degradation

1. Before each LLM completion, `llm.Router` queries `llm_usage` in PostgreSQL for the current UTC day (`YYYY-MM-DD`).
2. If `total_usd >= provider.daily_budget_usd` (when `daily_budget_usd > 0`), the router returns `ErrBudgetExceeded` without calling the upstream API.
3. **vigil** degrades cleanly to **Tier-0 deterministic triage**: collectors, hash-chained witness events, `fanotify` alerts, Telegram notifications, and inline containment buttons continue working normally without interruption.
4. Set `daily_budget_usd: 0` only when using local zero-cost inference (`ollama`, `vllm`, `lmstudio`, `local`) or when budget enforcement is handled upstream by your provider account.

## Privacy & Redaction Guarantee

Before any request leaves the host for an LLM API:

- Secrets, tokens, JWTs, PEM blocks, and DSN passwords are replaced with `[REDACTED:<class>:<hash8>]`.
- Untrusted raw evidence enters **Pass 1** with zero tools enabled.
- Only structured `SanitizedEvidence` JSON reaches **Pass 2**.
