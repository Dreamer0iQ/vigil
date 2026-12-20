import { useEffect, useState } from "react";
import {
  Badge,
  Button,
  Divider,
  Group,
  NumberInput,
  Paper,
  PasswordInput,
  Progress,
  SegmentedControl,
  SimpleGrid,
  Stack,
  Switch,
  Text,
  TextInput,
} from "@mantine/core";
import { FloppyDisk, PlugsConnected } from "@phosphor-icons/react";
import { fmtNum, fmtUSD } from "../api";

interface ProvidersViewProps {
  provider: any;
  onSave: (payload: any) => Promise<void>;
  onTest: () => Promise<void>;
  testing: boolean;
}

export function ProvidersView({ provider, onSave, onTest, testing }: ProvidersViewProps) {
  const [preset, setPreset] = useState("openrouter");
  const [baseURL, setBaseURL] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [tier2Enabled, setTier2Enabled] = useState(false);
  const [tier2Model, setTier2Model] = useState("");
  const [budget, setBudget] = useState<string | number>(2);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!provider) return;
    setPreset(provider.preset || "openrouter");
    setBaseURL(provider.base_url || "");
    setModel(provider.model || "");
    setApiKey("");
    setTier2Enabled(Boolean(provider.tier2_enabled));
    setTier2Model(provider.tier2_model || "");
    setBudget(provider.daily_budget_usd ?? 2);
  }, [provider]);

  const spend = Number(provider?.today_spend_usd) || 0;
  const cap = Number(provider?.daily_budget_usd) || 0;
  const pct = cap > 0 ? Math.min(100, (spend / cap) * 100) : 0;

  const handlePreset = (next: string) => {
    setPreset(next);
    const p = provider?.presets?.[next];
    if (p && next !== "custom") {
      setBaseURL(p.base_url || "");
      setModel(p.model || "");
    }
  };

  const handleSubmit = async () => {
    setSaving(true);
    try {
      const payload: any = {
        preset,
        base_url: baseURL.trim(),
        model: model.trim(),
        tier2_enabled: tier2Enabled,
        tier2_model: tier2Model.trim(),
      };
      if (apiKey.trim()) payload.api_key = apiKey.trim();
      const parsedBudget = Number(budget);
      if (budget !== "" && Number.isFinite(parsedBudget) && parsedBudget >= 0) {
        payload.daily_budget_usd = parsedBudget;
      }
      await onSave(payload);
      setApiKey("");
    } finally {
      setSaving(false);
    }
  };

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
        <Stack gap="md">
          <Group justify="space-between" wrap="wrap">
            <Text size="sm" fw={600}>Provider Configuration</Text>
            <SegmentedControl
              value={preset}
              onChange={handlePreset}
              data={[
                { label: "OpenRouter", value: "openrouter" },
                { label: "DeepSeek", value: "deepseek" },
                { label: "Custom", value: "custom" },
              ]}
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
            <PasswordInput
              label="API Key (leave blank to keep existing)"
              placeholder={provider?.has_api_key ? provider.api_key_masked || "••••••••" : "sk-..."}
              value={apiKey}
              onChange={(e) => setApiKey(e.currentTarget.value)}
              classNames={{ input: "mono" }}
            />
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

          <Group justify="space-between">
            <Switch
              label="Enable Tier-2 escalation on compromise"
              checked={tier2Enabled}
              onChange={(e) => setTier2Enabled(e.currentTarget.checked)}
            />
            {tier2Enabled && (
              <TextInput
                placeholder="Tier-2 model (e.g. anthropic/claude-sonnet-4)"
                value={tier2Model}
                onChange={(e) => setTier2Model(e.currentTarget.value)}
                w={300}
                classNames={{ input: "mono" }}
              />
            )}
          </Group>

          <Group justify="flex-end" gap="xs">
            <Button
              variant="default"
              leftSection={<PlugsConnected size={14} />}
              loading={testing}
              onClick={onTest}
            >
              Test Connection
            </Button>
            <Button
              variant="filled"
              className="vigil-btn-primary"
              leftSection={<FloppyDisk size={14} />}
              loading={saving}
              onClick={handleSubmit}
            >
              Save Changes
            </Button>
          </Group>
        </Stack>
      </Paper>
    </Stack>
  );
}
