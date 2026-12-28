import { type FormEvent, useEffect, useRef, useState } from "react";
import {
  Badge,
  Button,
  Checkbox,
  Divider,
  Group,
  NumberInput,
  Paper,
  PasswordInput,
  Progress,
  SegmentedControl,
  Select,
  SimpleGrid,
  Skeleton,
  Stack,
  Switch,
  Text,
  TextInput,
} from "@mantine/core";
import { FloppyDisk, PlugsConnected } from "@phosphor-icons/react";
import { AI_MODE_OPTIONS, AIMode, fmtNum, fmtUSD, normalizeAIMode } from "../api";
import { providerConfigSignature } from "../utils/v052";

const PRIMARY_PRESET_OPTIONS = [
  { label: "OpenRouter", value: "openrouter" },
  { label: "DeepSeek", value: "deepseek" },
  { label: "OpenCode", value: "opencode" },
  { label: "Ollama (Local)", value: "ollama" },
  { label: "vLLM (Local)", value: "vllm" },
  { label: "LM Studio (Local)", value: "lmstudio" },
  { label: "Local OpenAI", value: "local" },
  { label: "Custom", value: "custom" },
];

const FALLBACK_PRESET_OPTIONS = [
  { label: "Disabled", value: "" },
  ...PRIMARY_PRESET_OPTIONS,
];

export interface ProviderDraft {
  preset: string;
  base_url: string;
  model: string;
  api_key?: string;
}

interface ProvidersViewProps {
  provider: any;
  loading?: boolean;
  aiMode?: AIMode;
  aiModeUpdating?: boolean;
  onChangeAIMode?: (mode: AIMode) => Promise<boolean | void>;
  onSave: (payload: any) => Promise<boolean>;
  onTest: (draft: ProviderDraft) => Promise<void>;
  testing: boolean;
}

export function ProvidersView({
  provider,
  loading = false,
  aiMode,
  aiModeUpdating = false,
  onChangeAIMode,
  onSave,
  onTest,
  testing,
}: ProvidersViewProps) {
  const [preset, setPreset] = useState("openrouter");
  const [baseURL, setBaseURL] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [clearApiKey, setClearApiKey] = useState(false);
  const [tier2Enabled, setTier2Enabled] = useState(false);
  const [tier2BaseURL, setTier2BaseURL] = useState("");
  const [tier2Model, setTier2Model] = useState("");
  const [tier2APIKey, setTier2APIKey] = useState("");
  const [clearTier2ApiKey, setClearTier2ApiKey] = useState(false);
  const [tier2InputCost, setTier2InputCost] = useState<string | number>(0);
  const [tier2OutputCost, setTier2OutputCost] = useState<string | number>(0);
  const [fallbackPreset, setFallbackPreset] = useState("");
  const [fallbackBaseURL, setFallbackBaseURL] = useState("");
  const [fallbackModel, setFallbackModel] = useState("");
  const [fallbackAPIKey, setFallbackAPIKey] = useState("");
  const [clearFallbackApiKey, setClearFallbackApiKey] = useState(false);
  const [budget, setBudget] = useState<string | number>(2);
  const [selectedAIMode, setSelectedAIMode] = useState<AIMode>(normalizeAIMode(aiMode || provider?.ai_mode));
  const [saving, setSaving] = useState(false);

  const isDirty = Boolean(
    provider &&
      (preset !== (provider.preset || "openrouter") ||
        baseURL.trim() !== String(provider.base_url || "").trim() ||
        model.trim() !== String(provider.model || "").trim() ||
        apiKey.trim() !== "" ||
        clearApiKey ||
        tier2Enabled !== Boolean(provider.tier2_enabled) ||
        tier2BaseURL.trim() !== String(provider.tier2_base_url || "").trim() ||
        tier2Model.trim() !== String(provider.tier2_model || "").trim() ||
        tier2APIKey.trim() !== "" ||
        clearTier2ApiKey ||
        Number(tier2InputCost) !== Number(provider.tier2_input_cost_per_m ?? 0) ||
        Number(tier2OutputCost) !== Number(provider.tier2_output_cost_per_m ?? 0) ||
        fallbackPreset !== (provider.fallback_preset || "") ||
        fallbackBaseURL.trim() !== String(provider.fallback_base_url || "").trim() ||
        fallbackModel.trim() !== String(provider.fallback_model || "").trim() ||
        fallbackAPIKey.trim() !== "" ||
        clearFallbackApiKey ||
        Number(budget) !== Number(provider.daily_budget_usd ?? 2))
  );

  const isDirtyRef = useRef(false);
  isDirtyRef.current = isDirty;
  const initializedRef = useRef(false);
  const lastConfigSigRef = useRef("");
  const forceSyncNextProviderRef = useRef(false);
  const prevAiModePropRef = useRef(aiMode);

  useEffect(() => {
    if (aiMode && aiMode !== prevAiModePropRef.current) {
      setSelectedAIMode(normalizeAIMode(aiMode));
    }
    prevAiModePropRef.current = aiMode;
  }, [aiMode]);

  useEffect(() => {
    if (!provider) return;
    const nextSig = providerConfigSignature(provider);
    const shouldForce = forceSyncNextProviderRef.current;
    if (
      initializedRef.current &&
      !shouldForce &&
      (isDirtyRef.current || nextSig === lastConfigSigRef.current)
    ) {
      return;
    }
    initializedRef.current = true;
    forceSyncNextProviderRef.current = false;
    lastConfigSigRef.current = nextSig;

    setPreset(provider.preset || "openrouter");
    setBaseURL(provider.base_url || "");
    setModel(provider.model || "");
    setSelectedAIMode(normalizeAIMode(aiMode || provider.ai_mode));
    setApiKey("");
    setClearApiKey(false);
    setTier2Enabled(Boolean(provider.tier2_enabled));
    setTier2BaseURL(provider.tier2_base_url || "");
    setTier2Model(provider.tier2_model || "");
    setTier2APIKey("");
    setClearTier2ApiKey(false);
    setTier2InputCost(provider.tier2_input_cost_per_m ?? 0);
    setTier2OutputCost(provider.tier2_output_cost_per_m ?? 0);
    setFallbackPreset(provider.fallback_preset || "");
    setFallbackBaseURL(provider.fallback_base_url || "");
    setFallbackModel(provider.fallback_model || "");
    setFallbackAPIKey("");
    setClearFallbackApiKey(false);
    setBudget(provider.daily_budget_usd ?? 2);
  }, [provider, aiMode]);

  const spend = Number(provider?.today_spend_usd) || 0;
  const cap = Number(provider?.daily_budget_usd) || 0;
  const pct = cap > 0 ? Math.min(100, (spend / cap) * 100) : 0;

  const handlePreset = (next: string | null) => {
    if (!next) return;
    setPreset(next);
    const p = provider?.presets?.[next];
    if (p && next !== "custom") {
      setBaseURL(p.base_url || "");
      setModel(p.model || "");
    }
  };

  const handleFallbackPreset = (next: string | null) => {
    const val = next || "";
    setFallbackPreset(val);
    if (!val) {
      setFallbackBaseURL("");
      setFallbackModel("");
      setFallbackAPIKey("");
      setClearFallbackApiKey(false);
      return;
    }
    const p = provider?.presets?.[val];
    if (p && val !== "custom") {
      setFallbackBaseURL(p.base_url || "");
      setFallbackModel(p.model || "");
    }
  };

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    try {
      const payload: any = {
        preset,
        base_url: baseURL.trim(),
        model: model.trim(),
        ai_mode: selectedAIMode,
        tier2_enabled: tier2Enabled,
        tier2_base_url: tier2BaseURL.trim(),
        tier2_model: tier2Model.trim(),
        fallback_preset: fallbackPreset,
        fallback_base_url: fallbackPreset ? fallbackBaseURL.trim() : "",
        fallback_model: fallbackPreset ? fallbackModel.trim() : "",
      };
      if (clearApiKey && !apiKey.trim()) {
        payload.clear_api_key = true;
      } else if (apiKey.trim()) {
        payload.api_key = apiKey.trim();
      }
      if (clearTier2ApiKey && !tier2APIKey.trim()) {
        payload.clear_tier2_api_key = true;
      } else if (tier2APIKey.trim()) {
        payload.tier2_api_key = tier2APIKey.trim();
      }
      if (fallbackPreset) {
        if (clearFallbackApiKey && !fallbackAPIKey.trim()) {
          payload.clear_fallback_api_key = true;
        } else if (fallbackAPIKey.trim()) {
          payload.fallback_api_key = fallbackAPIKey.trim();
        }
      }
      const parsedT2In = Number(tier2InputCost);
      if (tier2InputCost !== "" && Number.isFinite(parsedT2In) && parsedT2In >= 0) {
        payload.tier2_input_cost_per_m = parsedT2In;
      }
      const parsedT2Out = Number(tier2OutputCost);
      if (tier2OutputCost !== "" && Number.isFinite(parsedT2Out) && parsedT2Out >= 0) {
        payload.tier2_output_cost_per_m = parsedT2Out;
      }
      const parsedBudget = Number(budget);
      if (budget !== "" && Number.isFinite(parsedBudget) && parsedBudget >= 0) {
        payload.daily_budget_usd = parsedBudget;
      }
      const ok = await onSave(payload);
      if (ok) {
        forceSyncNextProviderRef.current = true;
        isDirtyRef.current = false;
        setApiKey("");
        setTier2APIKey("");
        setFallbackAPIKey("");
        setClearApiKey(false);
        setClearTier2ApiKey(false);
        setClearFallbackApiKey(false);
      }
    } finally {
      setSaving(false);
    }
  };

  if (loading && !provider) {
    return (
      <Stack gap="md">
        <Paper p="md">
          <Group justify="space-between" mb="xs">
            <Stack gap={6}>
              <Skeleton height={14} width={140} radius="xs" />
              <Skeleton height={11} width={260} radius="xs" />
            </Stack>
            <Skeleton height={22} width={78} radius="xl" />
          </Group>
          <Skeleton height={8} width="100%" radius="sm" />
        </Paper>
        <Paper p="md">
          <Stack gap="md">
            <Group justify="space-between">
              <Skeleton height={14} width={160} radius="xs" />
              <Skeleton height={30} width={220} radius="sm" />
            </Group>
            <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
              <Skeleton height={54} radius="sm" />
              <Skeleton height={54} radius="sm" />
              <Skeleton height={54} radius="sm" />
              <Skeleton height={54} radius="sm" />
            </SimpleGrid>
            <Group justify="flex-end" gap="xs">
              <Skeleton height={34} width={132} radius="sm" />
              <Skeleton height={34} width={118} radius="sm" />
            </Group>
          </Stack>
        </Paper>
      </Stack>
    );
  }

  const activeModeInfo = AI_MODE_OPTIONS.find((m) => m.value === selectedAIMode) || AI_MODE_OPTIONS[1];

  return (
    <Stack gap="md">
      <Paper p="md">
        <Group justify="space-between" mb="xs">
          <div>
            <Text size="sm" fw={600}>Daily LLM Budget</Text>
            <Text size="xs" c="dimmed" className="mono num">
              {fmtUSD(spend)} spent today · {fmtNum(provider?.calls_today)} calls ·{" "}
              {(Number(provider?.cache_hit_pct) || 0).toFixed(1)}% cache hit
            </Text>
          </div>
          <Badge variant="outline" color={pct >= 90 ? "red" : pct >= 70 ? "yellow" : "green"}>
            {cap > 0 ? `${fmtUSD(cap)} cap` : "unlimited"}
          </Badge>
        </Group>
        <Progress
          value={pct}
          color={pct >= 90 ? "red" : pct >= 70 ? "yellow" : "var(--vigil-primary-bg)"}
          className={pct >= 70 ? undefined : "vigil-progress-primary"}
          size="sm"
          radius="sm"
        />
      </Paper>

      <Paper p="md">
        <Stack gap="xs">
          <Group justify="space-between" wrap="wrap" gap="sm">
            <div>
              <Group gap="xs">
                <Text size="sm" fw={600}>AI Coverage &amp; Depth Mode</Text>
                <Badge variant="light" size="xs" color={selectedAIMode === "eco" ? "yellow" : selectedAIMode === "deep" ? "violet" : "cyan"}>
                  {activeModeInfo.label}
                </Badge>
              </Group>
              <Text size="xs" c="dimmed">
                {activeModeInfo.detail}
              </Text>
            </div>
            <SegmentedControl
              aria-label="AI Coverage and Depth Mode"
              size="xs"
              disabled={aiModeUpdating}
              value={selectedAIMode}
              onChange={async (val) => {
                const next = normalizeAIMode(val);
                const prev = selectedAIMode;
                if (next === prev) return;
                setSelectedAIMode(next);
                if (onChangeAIMode) {
                  try {
                    const ok = await onChangeAIMode(next);
                    if (ok === false) {
                      setSelectedAIMode(normalizeAIMode(aiMode || provider?.ai_mode || prev));
                    }
                  } catch {
                    setSelectedAIMode(normalizeAIMode(aiMode || provider?.ai_mode || prev));
                  }
                }
              }}
              data={AI_MODE_OPTIONS.map((opt) => ({
                value: opt.value,
                label: opt.label,
              }))}
            />
          </Group>
          <Text size="xs" c="dimmed">
            Protected Security Core (MAYDAY, intrusion, tamper, cron persistence, new KEV/CVSS ≥ 9, Ask AI, Threat Hunt, Analyze) and Smart Disk Clean always stay LLM-enabled.
          </Text>
        </Stack>
      </Paper>

      <Paper p="md">
        <form onSubmit={handleSubmit}>
          <Stack gap="md">
            <Group justify="space-between" wrap="wrap">
              <Group gap="xs">
                <Text size="sm" fw={600}>Provider Configuration</Text>
                {isDirty && (
                  <Badge variant="light" color="yellow" size="xs">
                    Unsaved changes
                  </Badge>
                )}
              </Group>
              <Select
                aria-label="Primary provider preset"
                value={preset}
                onChange={handlePreset}
                data={PRIMARY_PRESET_OPTIONS}
                allowDeselect={false}
                w={220}
              />
            </Group>

            <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
              <TextInput
                label="Base URL"
                value={baseURL}
                onChange={(e) => setBaseURL(e.currentTarget.value)}
                classNames={{ input: "mono" }}
              />
              <TextInput
                label="Model"
                value={model}
                onChange={(e) => setModel(e.currentTarget.value)}
                classNames={{ input: "mono" }}
              />
              <Stack gap={6}>
                <PasswordInput
                  label="API Key (leave blank to keep existing)"
                  placeholder={provider?.has_api_key ? provider.api_key_masked || "••••••••" : "sk-..."}
                  value={apiKey}
                  disabled={clearApiKey}
                  onChange={(e) => {
                    const next = e.currentTarget.value;
                    setApiKey(next);
                    if (next.trim()) setClearApiKey(false);
                  }}
                  classNames={{ input: "mono" }}
                />
                {provider?.has_api_key && (
                  <Checkbox
                    size="xs"
                    label="Clear saved API key"
                    checked={clearApiKey}
                    onChange={(e) => {
                      const next = e.currentTarget.checked;
                      setClearApiKey(next);
                      if (next) setApiKey("");
                    }}
                  />
                )}
              </Stack>
              <NumberInput
                label="Daily Budget (USD)"
                value={budget}
                onChange={setBudget}
                min={0}
                step={0.5}
                decimalScale={2}
                classNames={{ input: "mono num" }}
              />
            </SimpleGrid>

            <Divider />

            <Stack gap="sm">
              <Switch
                label="Enable Tier-2 escalation on compromise"
                checked={tier2Enabled}
                onChange={(e) => setTier2Enabled(e.currentTarget.checked)}
              />
              {tier2Enabled && (
                <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
                  <TextInput
                    label="Tier-2 Model"
                    placeholder="anthropic/claude-sonnet-4"
                    value={tier2Model}
                    onChange={(e) => setTier2Model(e.currentTarget.value)}
                    classNames={{ input: "mono" }}
                  />
                  <TextInput
                    label="Tier-2 Base URL (optional)"
                    placeholder="Inherits primary Base URL"
                    value={tier2BaseURL}
                    onChange={(e) => setTier2BaseURL(e.currentTarget.value)}
                    classNames={{ input: "mono" }}
                  />
                  <NumberInput
                    label="Tier-2 Input Cost ($ / 1M tokens)"
                    value={tier2InputCost}
                    onChange={setTier2InputCost}
                    min={0}
                    step={0.1}
                    decimalScale={4}
                    classNames={{ input: "mono num" }}
                  />
                  <NumberInput
                    label="Tier-2 Output Cost ($ / 1M tokens)"
                    value={tier2OutputCost}
                    onChange={setTier2OutputCost}
                    min={0}
                    step={0.5}
                    decimalScale={4}
                    classNames={{ input: "mono num" }}
                  />
                  <Stack gap={6}>
                    <PasswordInput
                      label="Tier-2 API Key (optional, leave blank to inherit/keep)"
                      placeholder={provider?.has_tier2_api_key ? provider.tier2_api_key_masked || "••••••••" : "sk-..."}
                      value={tier2APIKey}
                      disabled={clearTier2ApiKey}
                      onChange={(e) => {
                        const next = e.currentTarget.value;
                        setTier2APIKey(next);
                        if (next.trim()) setClearTier2ApiKey(false);
                      }}
                      classNames={{ input: "mono" }}
                    />
                    {provider?.has_tier2_api_key && (
                      <Checkbox
                        size="xs"
                        label="Clear saved Tier-2 API key"
                        checked={clearTier2ApiKey}
                        onChange={(e) => {
                          const next = e.currentTarget.checked;
                          setClearTier2ApiKey(next);
                          if (next) setTier2APIKey("");
                        }}
                      />
                    )}
                  </Stack>
                </SimpleGrid>
              )}
            </Stack>

            <Divider />

            <Stack gap="sm">
              <Group justify="space-between" wrap="wrap">
                <div>
                  <Text size="sm" fw={600}>Failover Provider (Optional)</Text>
                  <Text size="xs" c="dimmed">
                    Used automatically when the primary LLM endpoint is unavailable or rate-limited.
                  </Text>
                </div>
                <Select
                  aria-label="Fallback provider preset"
                  value={fallbackPreset}
                  onChange={handleFallbackPreset}
                  data={FALLBACK_PRESET_OPTIONS}
                  allowDeselect={false}
                  w={220}
                />
              </Group>
              {fallbackPreset && (
                <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
                  <TextInput
                    label="Fallback Base URL"
                    value={fallbackBaseURL}
                    onChange={(e) => setFallbackBaseURL(e.currentTarget.value)}
                    classNames={{ input: "mono" }}
                  />
                  <TextInput
                    label="Fallback Model"
                    value={fallbackModel}
                    onChange={(e) => setFallbackModel(e.currentTarget.value)}
                    classNames={{ input: "mono" }}
                  />
                  <Stack gap={6}>
                    <PasswordInput
                      label="Fallback API Key (leave blank to keep existing)"
                      placeholder={provider?.has_fallback_api_key ? provider.fallback_api_key_masked || "••••••••" : "sk-..."}
                      value={fallbackAPIKey}
                      disabled={clearFallbackApiKey}
                      onChange={(e) => {
                        const next = e.currentTarget.value;
                        setFallbackAPIKey(next);
                        if (next.trim()) setClearFallbackApiKey(false);
                      }}
                      classNames={{ input: "mono" }}
                    />
                    {provider?.has_fallback_api_key && (
                      <Checkbox
                        size="xs"
                        label="Clear saved fallback API key"
                        checked={clearFallbackApiKey}
                        onChange={(e) => {
                          const next = e.currentTarget.checked;
                          setClearFallbackApiKey(next);
                          if (next) setFallbackAPIKey("");
                        }}
                      />
                    )}
                  </Stack>
                </SimpleGrid>
              )}
            </Stack>

            <Group justify="flex-end" gap="xs">
              <Button
                type="button"
                variant="default"
                leftSection={<PlugsConnected size={14} />}
                loading={testing}
                onClick={() =>
                  onTest({
                    preset,
                    base_url: baseURL.trim(),
                    model: model.trim(),
                    ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
                  })
                }
              >
                Test Connection
              </Button>
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                leftSection={<FloppyDisk size={14} />}
                loading={saving}
              >
                Save Changes
              </Button>
            </Group>
          </Stack>
        </form>
      </Paper>
    </Stack>
  );
}
