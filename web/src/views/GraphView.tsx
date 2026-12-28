import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Anchor,
  Breadcrumbs,
  Button,
  Group,
  Paper,
  SegmentedControl,
  Skeleton,
  Stack,
  Text,
  useComputedColorScheme,
} from "@mantine/core";
import { ArrowLeft, ArrowsClockwise, WarningCircle } from "@phosphor-icons/react";
import { Background, BackgroundVariant, Controls, Node, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import "./graph.css";
import { FitViewHelper, nodeTypes } from "./graph/GraphNodes";
import { GraphInspector } from "./graph/GraphInspector";
import { buildHubGraphElements, buildNodeGraphElements } from "./graph/graphLayout";
import {
  GraphViewProps,
  InspectorItem,
  TONE_HEX_DARK,
  TONE_HEX_LIGHT,
  TonePalette,
} from "./graph/graphTypes";

// ---- Main GraphView Component ----

export function GraphView({
  overview,
  nodeDetail,
  overviewLoading,
  overviewError,
  nodeLoading,
  nodeError,
  selectedNodeId,
  onSelectNode,
  onRefresh,
  onOpenIncident,
  onUndoAction,
}: GraphViewProps) {
  const colorScheme = useComputedColorScheme("dark");
  const isDark = colorScheme === "dark";
  const palette: TonePalette = isDark ? TONE_HEX_DARK : TONE_HEX_LIGHT;
  const focusStroke = isDark ? "#ededed" : "#111113";
  const labelBgFill = isDark ? "#09090b" : "#fafafa";
  const labelBgBorder = isDark ? "#27272a" : "#d4d4d8";
  const mutedLabelFill = isDark ? "#a1a1aa" : "#52525b";

  const [filter, setFilter] = useState("attention");
  const [inspected, setInspected] = useState<InspectorItem | null>(null);
  const inspectedRef = useRef<InspectorItem | null>(null);
  inspectedRef.current = inspected;

  useEffect(() => {
    setInspected(null);
  }, [selectedNodeId]);

  const hub = overview?.hub || {};
  const totals = overview?.totals || {};
  const allNodes: any[] = overview?.nodes || [];
  const activeNode = nodeDetail?.node || null;
  const activeError = selectedNodeId ? nodeError : overviewError;
  const hasLoadedData = selectedNodeId ? Boolean(nodeDetail) : Boolean(overview);
  const isNodeLoading = Boolean(selectedNodeId && (nodeLoading ?? !nodeDetail) && !nodeDetail && !nodeError);
  const isHubLoading = Boolean(!selectedNodeId && (overviewLoading ?? !overview) && !overview && !overviewError);

  const { rfNodes, rfEdges, quietSummaryCount } = useMemo(() => {
    const themeStyle = { palette, focusStroke, labelBgFill, labelBgBorder, mutedLabelFill };
    if (!selectedNodeId) {
      // Level 1: Hub -> Child Nodes
      return buildHubGraphElements(allNodes, hub, inspected, themeStyle, setInspected, onSelectNode);
    }
    // Level 2: 3-Stage Node -> Services -> Aggregated Defense Outcomes
    return buildNodeGraphElements(nodeDetail, filter, inspected, themeStyle, setInspected);
  }, [
    selectedNodeId,
    allNodes,
    hub,
    nodeDetail,
    filter,
    inspected,
    palette,
    focusStroke,
    labelBgFill,
    labelBgBorder,
    mutedLabelFill,
    onSelectNode,
  ]);

  const rfNodesRef = useRef<Node[]>([]);
  rfNodesRef.current = rfNodes;

  useEffect(() => {
    const cur = inspectedRef.current;
    if (!cur) return;
    const nodes = rfNodesRef.current;
    if (cur.kind === "node") {
      if (!selectedNodeId) {
        const match = nodes.find((n) => n.type === "childNode" && n.id === cur.data?.id);
        setInspected(match ? { kind: "node", data: (match.data as any).node } : null);
      } else {
        const match = nodes.find((n) => n.type === "hostAnchorNode");
        setInspected(match ? { kind: "node", data: (match.data as any).node } : null);
      }
      return;
    }
    if (!selectedNodeId) {
      setInspected(null);
      return;
    }
    if (cur.kind === "service") {
      const match = nodes.find((n) => n.type === "serviceNode" && n.id === cur.data?.id);
      setInspected(
        match
          ? {
              kind: "service",
              data: (match.data as any).service,
              outcomes: (match.data as any).outcomes || [],
            }
          : null
      );
      return;
    }
    if (cur.kind === "outcome_group") {
      const match = nodes.find(
        (n) => n.type === "outcomeNode" && (n.data as any)?.group?.id === cur.group?.id
      );
      setInspected(match ? { kind: "outcome_group", group: (match.data as any).group } : null);
      return;
    }
    if (cur.kind === "quiet_summary") {
      const match = nodes.find((n) => n.type === "summaryNode");
      setInspected(
        match ? { kind: "quiet_summary", services: (match.data as any).services || [] } : null
      );
    }
  }, [overview, nodeDetail, selectedNodeId, filter]);

  const handleNodeClick = (_: any, node: Node) => {
    if (!selectedNodeId) {
      if (node.type === "childNode") {
        const n = (node.data as any).node;
        setInspected({ kind: "node", data: n });
        onSelectNode(n.id);
      }
      return;
    }
    const d = node.data as any;
    if (node.type === "hostAnchorNode") {
      setInspected({ kind: "node", data: d.node });
    } else if (node.type === "serviceNode") {
      setInspected({ kind: "service", data: d.service, outcomes: d.outcomes || [] });
    } else if (node.type === "outcomeNode") {
      setInspected({ kind: "outcome_group", group: d.group });
    } else if (node.type === "summaryNode") {
      setInspected({ kind: "quiet_summary", services: d.services || [] });
    }
  };

  return (
    <Stack gap="sm">
      {/* Header / Breadcrumbs */}
      <Paper p="sm">
        <Group justify="space-between" wrap="wrap" gap="sm">
          <Group gap="sm">
            {selectedNodeId && (
              <Button
                variant="default"
                leftSection={<ArrowLeft size={14} />}
                onClick={() => {
                  setInspected(null);
                  onSelectNode(null);
                }}
              >
                Back to Hub
              </Button>
            )}
            <Breadcrumbs separator="/">
              <Anchor
                component="button"
                type="button"
                size="sm"
                fw={selectedNodeId ? 400 : 600}
                c={selectedNodeId ? "dimmed" : "var(--vigil-text)"}
                onClick={() => {
                  setInspected(null);
                  onSelectNode(null);
                }}
              >
                Hub ({hub.name || "local"})
              </Anchor>
              {selectedNodeId && (
                <Text size="sm" fw={600} className="mono">
                  {activeNode?.name || selectedNodeId}
                </Text>
              )}
            </Breadcrumbs>
          </Group>

          <Group gap="xs">
            {selectedNodeId ? (
              <SegmentedControl
                value={filter}
                onChange={(val) => {
                  setFilter(val);
                  setInspected(null);
                }}
                data={[
                  { label: "Attention", value: "attention" },
                  { label: "Mitigated", value: "closed" },
                  { label: "Open Risks", value: "risks" },
                  { label: "All (capped)", value: "all" },
                ]}
              />
            ) : (
              <Group gap="sm">
                <Text size="xs" c="dimmed" className="num">
                  <span style={{ color: "var(--vigil-ok)", fontWeight: 500 }}>
                    {totals.nodes_online || 0}/{totals.nodes_total || 0}
                  </span>{" "}
                  online
                </Text>
                <Text size="xs" c="dimmed" className="num">
                  {totals.services_total || 0} services
                </Text>
                <Text size="xs" c="dimmed" className="num">
                  {totals.closed_total || 0} mitigated
                </Text>
                {(totals.open_risks_total || 0) > 0 && (
                  <Text size="xs" fw={500} className="num" style={{ color: "var(--vigil-crit)" }}>
                    {totals.open_risks_total} open risks
                  </Text>
                )}
              </Group>
            )}
            <ActionIcon variant="subtle" color="gray" size="md" onClick={onRefresh} title="Refresh graph" aria-label="Refresh graph">
              <ArrowsClockwise size={15} />
            </ActionIcon>
          </Group>
        </Group>
      </Paper>

      {/* Interactive React Flow Canvas */}
      <div className="vigil-flow-wrap">
        <div className="vigil-flow-stage">
          {isNodeLoading || isHubLoading ? (
            <div
              style={{
                height: "100%",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 24,
                padding: 24,
              }}
            >
              <Group gap="xl" align="center" wrap="nowrap" style={{ maxWidth: 860, width: "100%", justifyContent: "center" }}>
                <Paper p="sm" w={204} style={{ background: "var(--vigil-surface)" }}>
                  <Stack gap="xs">
                    <Group gap="xs" wrap="nowrap">
                      <Skeleton height={26} width={26} radius="sm" />
                      <Stack gap={6} style={{ flex: 1 }}>
                        <Skeleton height={12} width="75%" radius="xs" />
                        <Skeleton height={10} width="45%" radius="xs" />
                      </Stack>
                    </Group>
                    <Skeleton height={1} width="100%" />
                    <Skeleton height={10} width="80%" radius="xs" />
                    <Skeleton height={10} width="65%" radius="xs" />
                    <Skeleton height={10} width="70%" radius="xs" />
                  </Stack>
                </Paper>
                <Stack gap="sm" w={256}>
                  <Skeleton height={76} radius="sm" />
                  <Skeleton height={76} radius="sm" />
                  {selectedNodeId && <Skeleton height={76} radius="sm" />}
                </Stack>
                {selectedNodeId && (
                  <Stack gap="xs" w={280} visibleFrom="md">
                    <Skeleton height={48} radius="sm" />
                    <Skeleton height={48} radius="sm" />
                    <Skeleton height={48} radius="sm" />
                  </Stack>
                )}
              </Group>
              <Text size="xs" c="dimmed" className="mono">
                {selectedNodeId
                  ? `Loading defense graph for ${selectedNodeId}…`
                  : "Loading fleet defense topology…"}
              </Text>
            </div>
          ) : activeError && !hasLoadedData ? (
            <div
              style={{
                height: "100%",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                padding: 24,
              }}
            >
              <Alert
                variant="light"
                color="red"
                icon={<WarningCircle size={16} />}
                role="alert"
                maw={460}
              >
                <Stack gap="sm">
                  <Text size="xs">{activeError}</Text>
                  <Group gap="xs">
                    <Button size="xs" variant="default" onClick={onRefresh}>
                      Retry
                    </Button>
                    {selectedNodeId && (
                      <Button
                        size="xs"
                        variant="subtle"
                        color="gray"
                        onClick={() => {
                          setInspected(null);
                          onSelectNode(null);
                        }}
                      >
                        Back to Hub
                      </Button>
                    )}
                  </Group>
                </Stack>
              </Alert>
            </div>
          ) : (
            <>
              {activeError && hasLoadedData && (
                <Alert
                  variant="light"
                  color="red"
                  icon={<WarningCircle size={15} />}
                  role="alert"
                  style={{
                    position: "absolute",
                    top: 10,
                    left: 10,
                    right: 10,
                    zIndex: 10,
                  }}
                >
                  <Group justify="space-between" align="center" wrap="wrap" gap="xs">
                    <Text size="xs">Refresh failed: {activeError}</Text>
                    <Button size="xs" variant="default" onClick={onRefresh}>
                      Retry
                    </Button>
                  </Group>
                </Alert>
              )}
              <ReactFlow
                key={selectedNodeId ? `node-${selectedNodeId}-${filter}` : "hub"}
                nodes={rfNodes}
                edges={rfEdges}
                nodeTypes={nodeTypes}
                fitView
                fitViewOptions={{ padding: 0.16, maxZoom: 1.15 }}
                minZoom={0.45}
                maxZoom={1.4}
                nodesConnectable={false}
                nodesFocusable={false}
                edgesFocusable={false}
                onlyRenderVisibleElements
                proOptions={{ hideAttribution: true }}
                onNodeClick={handleNodeClick}
                onPaneClick={() => setInspected(null)}
              >
                <FitViewHelper trigger={`${selectedNodeId || "hub"}:${filter}:${rfNodes.length > 0 ? "ready" : "empty"}`} />
                <Background variant={BackgroundVariant.Dots} gap={20} size={1} color="var(--vigil-dot)" />
                <Controls showInteractive={false} />
              </ReactFlow>
            </>
          )}
        </div>

        {/* Non-overlapping legend footer */}
        <Group
          gap="md"
          px="sm"
          py={7}
          style={{
            borderTop: "1px solid var(--vigil-border)",
            background: "var(--vigil-surface)",
            flexShrink: 0,
          }}
        >
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: palette.ok, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Closed</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: palette.blue, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Action</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 2, background: palette.teal, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Quarantine</Text>
          </Group>
          <Group gap={6}>
            <span style={{ width: 14, height: 0, borderTop: `2px dashed ${palette.crit}`, display: "inline-block" }} />
            <Text size="xs" c="dimmed" className="mono">Open Risk</Text>
          </Group>
          <Text size="xs" c="dimmed" ml="auto" className="mono">
            {isNodeLoading
              ? `Loading ${selectedNodeId}…`
              : selectedNodeId
              ? `${rfNodes.length} cards${quietSummaryCount > 0 ? ` · ${quietSummaryCount} quiet collapsed` : ""} · Click any card to inspect`
              : "Click any node to drill down into services"}
          </Text>
        </Group>
      </div>

      {/* Inspector Panel */}
      <GraphInspector
        inspected={inspected}
        selectedNodeId={selectedNodeId}
        palette={palette}
        onSelectNode={onSelectNode}
        onInspect={setInspected}
        onOpenIncident={onOpenIncident}
        onUndoAction={onUndoAction}
      />
    </Stack>
  );
}

export default GraphView;
