import { Button, Group, Modal, Stack, Text } from "@mantine/core";
import { canQuarantineVuln } from "../../api";
import type { PackageGroup, VulnFinding } from "./vulnHelpers";

export interface QuarantineConfirmState {
  title: string;
  service?: string;
  count: number;
  onConfirm: () => Promise<void>;
}

export function buildSingleQuarantineConfirm(
  v: VulnFinding,
  onConfirm: () => Promise<void>
): QuarantineConfirmState | null {
  if (!canQuarantineVuln(v)) return null;
  const svc = String(v.service || "").trim();
  if (!svc) return null;
  return {
    title: `Quarantine ${v.cve} (${v.pkg})`,
    service: svc,
    count: 1,
    onConfirm,
  };
}

export function buildPackageQuarantineConfirm(
  grp: PackageGroup,
  onConfirm: (targets: VulnFinding[]) => Promise<void>
): QuarantineConfirmState | null {
  const targets = grp.openItems.filter(canQuarantineVuln);
  const svc = String(grp.service || targets[0]?.service || "").trim();
  if (targets.length === 0 || !svc) return null;
  return {
    title:
      targets.length > 1
        ? `Quarantine ${grp.pkg} (${targets.length} CVEs)`
        : `Quarantine ${grp.pkg}`,
    service: svc,
    count: targets.length,
    onConfirm: () => onConfirm(targets),
  };
}

interface VulnQuarantineModalProps {
  quarantineConfirm: QuarantineConfirmState | null;
  onClose: () => void;
}

export function VulnQuarantineModal({ quarantineConfirm, onClose }: VulnQuarantineModalProps) {
  return (
    <Modal
      opened={Boolean(quarantineConfirm)}
      onClose={onClose}
      title={quarantineConfirm?.title || "Confirm Quarantine"}
    >
      <Stack gap="md">
        {quarantineConfirm?.service && quarantineConfirm.service !== "system" ? (
          <Text size="sm" c="dimmed">
            Quarantining will stop and disable the associated systemd service (
            <Text span className="mono">
              systemctl disable --now {quarantineConfirm.service}
            </Text>
            ) and mark {quarantineConfirm?.count || 0} CVE finding(s) as quarantined.
          </Text>
        ) : (
          <Text size="sm" c="dimmed">
            This finding is scoped to <Text span className="mono">system</Text>. Vigil will mark{" "}
            {quarantineConfirm?.count || 0} CVE finding(s) as quarantined without stopping a
            dedicated unit.
          </Text>
        )}
        <Group justify="flex-end" gap="xs">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="filled"
            color="red"
            onClick={async () => {
              const fn = quarantineConfirm?.onConfirm;
              onClose();
              if (fn) {
                await fn();
              }
            }}
          >
            Quarantine
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
