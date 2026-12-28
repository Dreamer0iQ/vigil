function normalizeModeStr(raw: unknown): "eco" | "balanced" | "deep" {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "eco" || s === "deep") return s;
  return "balanced";
}

/**
 * Returns true if a node has a usable out-of-band cloud binding configured.
 * Webhook controllers can act without a cloud_instance_id; IaaS providers
 * (Hetzner, Proxmox, etc.) require a non-empty cloud_instance_id.
 */
export function hasNodeCloudBinding(node: any): boolean {
  const cloudProv = String(node?.cloud_provider || "").trim().toLowerCase();
  if (!cloudProv || cloudProv === "none" || cloudProv === "noop") {
    return false;
  }
  if (cloudProv === "webhook") {
    return true;
  }
  return Boolean(String(node?.cloud_instance_id || "").trim());
}

/**
 * Computes a stable signature of non-telemetry provider configuration fields so
 * periodic SSE spend/call updates do not reset unsaved form inputs.
 */
export function providerConfigSignature(provider: any): string {
  if (!provider) return "";
  return JSON.stringify([
    provider.preset || "openrouter",
    provider.base_url || "",
    provider.model || "",
    normalizeModeStr(provider.ai_mode),
    Boolean(provider.has_api_key),
    provider.api_key_masked || "",
    Boolean(provider.tier2_enabled),
    provider.tier2_base_url || "",
    provider.tier2_model || "",
    Boolean(provider.has_tier2_api_key),
    provider.tier2_api_key_masked || "",
    provider.tier2_input_cost_per_m ?? 0,
    provider.tier2_output_cost_per_m ?? 0,
    provider.fallback_preset || "",
    provider.fallback_base_url || "",
    provider.fallback_model || "",
    Boolean(provider.has_fallback_api_key),
    provider.fallback_api_key_masked || "",
    provider.daily_budget_usd ?? 2,
  ]);
}
