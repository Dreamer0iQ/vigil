import { useState } from "react";
import { Button, Group, SegmentedControl, Stack, Text } from "@mantine/core";
import { Pause, Play, Trash } from "@phosphor-icons/react";
import { fmtTimeShort, fmtUSD } from "../api";

interface TraceViewProps {
  events: any[];
  paused: boolean;
  onTogglePause: () => void;
  onClear: () => void;
}

function traceTypeColor(type?: string): string {
  if (type === "mayday") return "var(--vigil-crit)";
  if (type === "agent_step") return "var(--vigil-info)";
  if (type === "incident_created") return "var(--vigil-warn)";
  return "var(--vigil-muted)";
}

export function TraceView({ events, paused, onTogglePause, onClear }: TraceViewProps) {
  const [filter, setFilter] = useState("all");

  const filtered = events.filter((ev) => {
    const t = String(ev.type || "");
    if (filter === "all") return true;
    if (filter === "incident") return t.startsWith("incident");
    if (filter === "heartbeat") {
      return (
        t === "heartbeat" ||
        t === "node_online" ||
        t === "node_offline" ||
        t === "node_updated" ||
        t === "node_repinned"
      );
    }
    return t === filter;
  });

  return (
    <Stack gap="md">
      <Group justify="space-between" wrap="wrap" gap="sm">
        <SegmentedControl
          value={filter}
          onChange={setFilter}
          data={[
            { label: "All", value: "all" },
            { label: "Agent", value: "agent_step" },
            { label: "Signals", value: "signal" },
            { label: "Incidents", value: "incident" },
            { label: "Nodes", value: "heartbeat" },
            { label: "Mayday", value: "mayday" },
          ]}
        />
        <Group gap="xs">
          <Button
            variant="subtle"
            color="gray"
            leftSection={paused ? <Play size={14} /> : <Pause size={14} />}
            onClick={onTogglePause}
          >
            {paused ? "Resume" : "Pause"}
          </Button>
          <Button variant="subtle" color="gray" leftSection={<Trash size={14} />} onClick={onClear}>
            Clear
          </Button>
        </Group>
      </Group>

      <div className="vigil-trace-scroll">
        {filtered.length === 0 ? (
          <Text size="xs" c="dimmed" ta="center" py="xl" className="mono">
            Waiting for live SSE events…
          </Text>
        ) : (
          filtered.map((ev, i) => {
            const p = ev.payload || {};
            const summary =
              typeof p === "string"
                ? p
                : p.summary || p.title || p.tool_name || p.reasoning || JSON.stringify(p);
            const cost = p.cost_usd ? fmtUSD(p.cost_usd, 5) : "";
            return (
              <div className="vigil-trace-row" key={`${ev.ts || i}-${i}`}>
                <span className="num" style={{ color: "var(--vigil-subtle)" }}>
                  {fmtTimeShort(ev.ts)}
                </span>
                <span style={{ color: traceTypeColor(ev.type), fontWeight: ev.type === "mayday" ? 600 : 500 }}>
                  {ev.type}
                </span>
                <span style={{ color: "var(--vigil-muted)" }}>{ev.node_id || "local"}</span>
                <span style={{ color: "var(--vigil-text)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {String(summary)}
                </span>
                <span className="num" style={{ color: "var(--vigil-ok)" }}>{cost}</span>
              </div>
            );
          })
        )}
      </div>
    </Stack>
  );
}
