import type { FormEvent } from "react";
import {
  ActionIcon,
  Button,
  Group,
  MantineColorScheme,
  Paper,
  PasswordInput,
  Stack,
  Text,
} from "@mantine/core";
import { Moon, Sun } from "@phosphor-icons/react";
import { SentinelLogo } from "./SentinelLogo";

interface LoginScreenProps {
  authed: boolean | null;
  bootError: string | null;
  bootRetrying: boolean;
  loginToken: string;
  loginError: string;
  colorScheme: MantineColorScheme;
  onToggleColorScheme: () => void;
  onLoginTokenChange: (val: string) => void;
  onLogin: (e: FormEvent) => void | Promise<void>;
  onBootRetry: () => void | Promise<void>;
  onSwitchToLogin: () => void;
}

export function LoginScreen({
  authed,
  bootError,
  bootRetrying,
  loginToken,
  loginError,
  colorScheme,
  onToggleColorScheme,
  onLoginTokenChange,
  onLogin,
  onBootRetry,
  onSwitchToLogin,
}: LoginScreenProps) {
  if (authed === null) {
    if (bootError) {
      return (
        <div className="vigil-login-wrap">
          <Paper p="xl" w={380} style={{ maxWidth: "100%" }} role="alert">
            <Stack gap="md">
              <Group justify="space-between">
                <Group gap="xs">
                  <SentinelLogo size={26} />
                  <Text size="lg" fw={600} style={{ letterSpacing: "-0.02em" }}>vigil</Text>
                </Group>
                <ActionIcon variant="subtle" color="gray" size="md" onClick={onToggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
                  {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
                </ActionIcon>
              </Group>
              <Stack gap={4}>
                <Text size="sm" fw={600} style={{ color: "var(--vigil-crit)" }}>
                  Unable to reach vigil server
                </Text>
                <Text size="xs" c="dimmed" className="mono">
                  {bootError}
                </Text>
              </Stack>
              <Group gap="xs">
                <Button
                  fullWidth
                  variant="filled"
                  className="vigil-btn-primary"
                  loading={bootRetrying}
                  onClick={onBootRetry}
                >
                  Retry
                </Button>
                <Button
                  fullWidth
                  variant="default"
                  disabled={bootRetrying}
                  onClick={onSwitchToLogin}
                >
                  Sign in
                </Button>
              </Group>
            </Stack>
          </Paper>
        </div>
      );
    }
    return (
      <div className="vigil-login-wrap">
        <SentinelLogo size={36} />
      </div>
    );
  }

  return (
    <div className="vigil-login-wrap">
      <Paper p="xl" w={360} style={{ maxWidth: "100%" }}>
        <form onSubmit={onLogin}>
          <Stack gap="md">
            <Group justify="space-between">
              <Group gap="xs">
                <SentinelLogo size={26} />
                <Text size="lg" fw={600} style={{ letterSpacing: "-0.02em" }}>vigil</Text>
              </Group>
              <ActionIcon variant="subtle" color="gray" size="md" onClick={onToggleColorScheme} title="Toggle theme" aria-label="Toggle theme">
                {colorScheme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </ActionIcon>
            </Group>
            <Text size="xs" c="dimmed">Autonomous server defense &amp; incident telemetry.</Text>
            <PasswordInput
              label="Access Token"
              description="Run sudo vigil token on your server to print the access token."
              placeholder="Enter dashboard token"
              value={loginToken}
              onChange={(e) => onLoginTokenChange(e.currentTarget.value)}
              required
              autoFocus
              error={loginError || undefined}
              classNames={{ input: "mono" }}
            />
            <Button type="submit" fullWidth variant="filled" className="vigil-btn-primary">
              Sign in
            </Button>
          </Stack>
        </form>
      </Paper>
    </div>
  );
}
