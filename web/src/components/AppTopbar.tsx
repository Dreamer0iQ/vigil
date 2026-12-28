import {
  ActionIcon,
  Badge,
  Button,
  Container,
  Group,
  MantineColorScheme,
  Menu,
  Text,
} from "@mantine/core";
import {
  CaretDown,
  ChatCircleText,
  Check,
  Moon,
  PlayCircle,
  Robot,
  ShieldCheck,
  SignOut,
  SlidersHorizontal,
  StopCircle,
  Sun,
} from "@phosphor-icons/react";
import { AI_MODE_OPTIONS, AIMode } from "../api";
import { SentinelLogo } from "./SentinelLogo";

interface AppTopbarProps {
  overview: any;
  sseState: "connecting" | "live" | "down";
  aiMode: AIMode;
  aiModeUpdating: boolean;
  autonomousMode: boolean;
  autonomyUpdating: boolean;
  paused: boolean;
  colorScheme: MantineColorScheme;
  onOpenAsk: () => void;
  onChangeAIMode: (mode: AIMode) => void;
  onToggleAutonomous: () => void;
  onKillSwitch: () => void;
  onToggleColorScheme: () => void;
  onLogout: () => void;
}

export function AppTopbar({
  overview,
  sseState,
  aiMode,
  aiModeUpdating,
  autonomousMode,
  autonomyUpdating,
  paused,
  colorScheme,
  onOpenAsk,
  onChangeAIMode,
  onToggleAutonomous,
  onKillSwitch,
  onToggleColorScheme,
  onLogout,
}: AppTopbarProps) {
  const sseColor = sseState === "live" ? "var(--vigil-ok)" : sseState === "down" ? "var(--vigil-crit)" : "var(--vigil-warn)";

  return (
    <header className="vigil-topbar">
      <Container size="xl" py={10}>
        <Group justify="space-between" wrap="nowrap" gap="xs">
          <Group gap={8} wrap="nowrap" style={{ minWidth: 0 }}>
            <SentinelLogo size={20} />
            <Text fw={600} size="sm" style={{ letterSpacing: "-0.02em" }}>vigil</Text>
            <Text size="sm" c="dimmed">/</Text>
            <Text size="xs" className="mono" c="dimmed" truncate>{overview?.node_name || "local"}</Text>
            <Text size="xs" c="dimmed" visibleFrom="xs">· {overview?.role || "solo"}</Text>
            {overview?.deploy_phase && overview.deploy_phase !== "normal" && (
              <Badge variant="light" color="yellow">{overview.deploy_phase}</Badge>
            )}
          </Group>

          <Group gap="xs" wrap="nowrap">
            <Group gap={6} visibleFrom="sm" mr={4}>
              <span className="vigil-status-dot" style={{ background: sseColor }} />
              <Text size="xs" c="dimmed">
                {sseState === "live" ? "Live" : sseState === "down" ? "Offline" : "Connecting"}
              </Text>
            </Group>
            <Button
              variant="default"
              size="xs"
              leftSection={<ChatCircleText size={14} />}
              onClick={onOpenAsk}
            >
              Ask vigil
            </Button>
            <Menu position="bottom-end" width={290} shadow="md">
              <Menu.Target>
                <Button
                  visibleFrom="md"
                  variant="default"
                  size="xs"
                  loading={aiModeUpdating}
                  leftSection={<SlidersHorizontal size={14} />}
                  rightSection={<CaretDown size={12} />}
                  title="AI Coverage & Depth Mode"
                >
                  {AI_MODE_OPTIONS.find((m) => m.value === aiMode)?.label || "Balanced"}
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                <Menu.Label>AI Coverage &amp; Depth Mode</Menu.Label>
                {AI_MODE_OPTIONS.map((opt) => (
                  <Menu.Item
                    key={opt.value}
                    rightSection={aiMode === opt.value ? <Check size={14} /> : null}
                    onClick={() => {
                      void onChangeAIMode(opt.value);
                    }}
                  >
                    <Text size="xs" fw={600}>{opt.label}</Text>
                    <Text size="xs" c="dimmed">{opt.shortDesc}</Text>
                  </Menu.Item>
                ))}
                <Menu.Divider />
                <Menu.Label>Protected Security Core &amp; Disk Clean always use AI</Menu.Label>
              </Menu.Dropdown>
            </Menu>
            <Button
              variant={autonomousMode ? "light" : "default"}
              color={autonomousMode ? "teal" : undefined}
              size="xs"
              loading={autonomyUpdating}
              leftSection={autonomousMode ? <Robot size={14} /> : <ShieldCheck size={14} />}
              onClick={onToggleAutonomous}
              title={autonomousMode ? "Autonomous Sentinel Mode is ON (click to switch to Supervised)" : "Supervised Mode (click to enable Autonomous Sentinel Mode)"}
            >
              {autonomousMode ? "Autonomous" : "Supervised"}
            </Button>
            <Button
              variant={paused ? "filled" : "subtle"}
              color={paused ? "red" : "gray"}
              size="xs"
              leftSection={paused ? <PlayCircle size={14} /> : <StopCircle size={14} />}
              onClick={onKillSwitch}
            >
              {paused ? "Resume" : "Pause"}
            </Button>
            <ActionIcon variant="subtle" color="gray" size="md" onClick={onToggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
              {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </ActionIcon>
            <ActionIcon variant="subtle" color="gray" size="md" onClick={onLogout} title="Sign out" aria-label="Sign out">
              <SignOut size={15} />
            </ActionIcon>
          </Group>
        </Group>
      </Container>
    </header>
  );
}
