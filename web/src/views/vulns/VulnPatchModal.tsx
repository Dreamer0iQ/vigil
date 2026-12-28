import { Alert, Badge, Button, Group, List, Modal, Skeleton, Stack, Text } from "@mantine/core";
import { ShieldCheck, WarningCircle, Wrench } from "@phosphor-icons/react";
import type { VulnPatchPlan } from "../../api";
import type { VulnFinding } from "./vulnHelpers";

interface VulnPatchModalProps {
  opened: boolean;
  target: VulnFinding | null;
  plan: VulnPatchPlan | null;
  loading: boolean;
  applying: boolean;
  error: string | null;
  applyError?: string | null;
  onClose: () => void;
  onConfirmApply: (vulnId: string) => void | Promise<void>;
}

function verdictMeta(verdict?: string): { label: string; color: string } {
  switch (String(verdict || "").toLowerCase()) {
    case "safe_patch":
      return { label: "Safe to patch", color: "green" };
    case "caution_restart":
      return { label: "Restart caution", color: "yellow" };
    case "high_risk":
      return { label: "High risk", color: "red" };
    case "reboot_required":
      return { label: "Reboot required", color: "red" };
    case "already_patched":
      return { label: "Already latest", color: "green" };
    default:
      return { label: "Not auto-patchable", color: "gray" };
  }
}

export function VulnPatchModal({
  opened,
  target,
  plan,
  loading,
  applying,
  error,
  applyError = null,
  onClose,
  onConfirmApply,
}: VulnPatchModalProps) {
  const pkgName = plan?.package || target?.pkg || "package";
  const cveLabel = plan?.cve || target?.cve || "";
  const vm = verdictMeta(plan?.verdict);
  const canApply = Boolean(!loading && !error && plan?.can_patch);
  const isDanger = plan?.risk_level === "high" || plan?.safe_to_apply === false;

  return (
    <Modal
      opened={opened}
      onClose={applying ? () => {} : onClose}
      closeOnClickOutside={!applying}
      closeOnEscape={!applying}
      size="lg"
      title={
        <Group gap="xs">
          <Wrench size={16} />
          <Text fw={600} size="sm">
            Fix / Patch Package: {pkgName}
          </Text>
          {cveLabel && (
            <Text size="xs" c="dimmed" className="mono">
              {cveLabel}
            </Text>
          )}
        </Group>
      }
    >
      <Stack gap="md">
        {loading ? (
          <Stack gap="sm" py="xs">
            <Group gap="xs">
              <Skeleton height={20} width={110} radius="sm" />
              <Skeleton height={20} width={96} radius="sm" />
            </Group>
            <Text size="xs" c="dimmed">
              Running package-manager dry-run simulation and AI safety check…
            </Text>
            <Skeleton height={54} radius="sm" />
            <Skeleton height={38} radius="sm" />
          </Stack>
        ) : error ? (
          <Alert color="red" icon={<WarningCircle size={16} />} title="Pre-flight check failed">
            <Text size="xs">{error}</Text>
          </Alert>
        ) : plan ? (
          <Stack gap="sm">
            <Group gap="xs" wrap="wrap">
              <Badge variant="light" color={vm.color}>
                {vm.label}
              </Badge>
              <Badge
                variant="outline"
                color={plan.analyzed_by === "llm" ? "blue" : "gray"}
                leftSection={<ShieldCheck size={12} />}
              >
                {plan.analyzed_by === "llm" ? "AI Safety Check" : "Deterministic Dry-Run"}
              </Badge>
              {plan.package_manager && (
                <Badge variant="dot" color="gray" className="mono">
                  {plan.package_manager}
                </Badge>
              )}
              {plan.node_id && (
                <Text size="xs" c="dimmed" className="mono">
                  node: {plan.node_id}
                </Text>
              )}
            </Group>

            <Text size="sm">{plan.summary}</Text>

            <Stack
              gap={4}
              p="xs"
              style={{
                borderRadius: "var(--mantine-radius-sm)",
                border: "1px solid var(--vigil-border)",
                background: "var(--vigil-surface-2)",
              }}
            >
              <Text size="xs" className="mono">
                Upgrade: {plan.package}
                {plan.current_version ? ` ${plan.current_version}` : ""}
                {plan.target_version ? ` → ${plan.target_version}` : ""}
              </Text>
              {plan.resolved_packages && plan.resolved_packages.length > 0 && (
                <Text size="xs" c="dimmed" className="mono">
                  Binary packages: {plan.resolved_packages.join(", ")}
                </Text>
              )}
              {plan.affected_cves && plan.affected_cves.length > 0 && (
                <Text size="xs" c="dimmed" className="mono">
                  Fixes {plan.affected_cves.length} open CVE(s): {plan.affected_cves.slice(0, 6).join(", ")}
                  {plan.affected_cves.length > 6 ? ` (+${plan.affected_cves.length - 6} more)` : ""}
                </Text>
              )}
              {plan.affected_services && plan.affected_services.length > 0 && (
                <Text size="xs" c="dimmed" className="mono">
                  Linked services: {plan.affected_services.join(", ")}
                </Text>
              )}
              {plan.reverse_deps && plan.reverse_deps.length > 0 && (
                <Text size="xs" c="dimmed" className="mono">
                  Installed reverse-deps: {plan.reverse_deps.slice(0, 8).join(", ")}
                  {plan.reverse_deps.length > 8 ? ` (+${plan.reverse_deps.length - 8} more)` : ""}
                </Text>
              )}
            </Stack>

            {plan.requires_reboot && (
              <Alert color="red" variant="light" title="Host reboot required (auto-patch blocked)">
                <Text size="xs">
                  Kernel security updates install a new kernel image that activates only on reboot. Schedule a maintenance kernel upgrade instead of live patching.
                </Text>
              </Alert>
            )}

            {!plan.requires_reboot && plan.requires_restart && (
              <Alert color="yellow" variant="light" title="Running services may need reload/restart">
                <Text size="xs">
                  Vigil upgrades libraries non-destructively (NEEDRESTART_MODE=l) so active connections stay up; reload affected services cleanly if needed for in-memory activation.
                </Text>
              </Alert>
            )}

            {plan.breaking_risks && plan.breaking_risks.length > 0 && (
              <div>
                <Text size="xs" fw={600} c="dimmed" mb={4}>
                  Compatibility & Risk Notes
                </Text>
                <List size="xs" spacing={2}>
                  {plan.breaking_risks.map((item, idx) => (
                    <List.Item key={idx}>{item}</List.Item>
                  ))}
                </List>
              </div>
            )}

            {plan.post_check_steps && plan.post_check_steps.length > 0 && (
              <div>
                <Text size="xs" fw={600} c="dimmed" mb={4}>
                  Post-Patch Checks
                </Text>
                <List size="xs" spacing={2}>
                  {plan.post_check_steps.map((step, idx) => (
                    <List.Item key={idx}>{step}</List.Item>
                  ))}
                </List>
              </div>
            )}

            {plan.dry_run_excerpt && (
              <details>
                <summary style={{ cursor: "pointer", fontSize: 12, color: "var(--vigil-muted)" }}>
                  Dry-run simulation output
                </summary>
                <pre
                  className="mono"
                  style={{
                    marginTop: 6,
                    padding: 8,
                    fontSize: 11,
                    maxHeight: 160,
                    overflow: "auto",
                    background: "var(--vigil-surface-2)",
                    borderRadius: 6,
                    border: "1px solid var(--vigil-border)",
                    whiteSpace: "pre-wrap",
                  }}
                >
                  {plan.dry_run_excerpt}
                </pre>
              </details>
            )}
          </Stack>
        ) : null}

        {applyError && (
          <Alert color="red" icon={<WarningCircle size={16} />} title="Patch failed" role="alert">
            <Text size="xs">{applyError}</Text>
          </Alert>
        )}

        <Group justify="flex-end" gap="xs" pt="xs">
          <Button variant="default" disabled={applying} onClick={onClose}>
            {canApply ? "Cancel" : "Close"}
          </Button>
          <Button
            variant="filled"
            color={isDanger ? "red" : undefined}
            className={!isDanger ? "vigil-btn-primary" : undefined}
            leftSection={<Wrench size={14} />}
            loading={applying}
            disabled={!canApply}
            onClick={() => {
              const id = plan?.vuln_id || target?.id;
              if (id) void onConfirmApply(id);
            }}
          >
            Apply Patch
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
