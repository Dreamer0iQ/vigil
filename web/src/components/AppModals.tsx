import { useEffect, useRef } from "react";
import {
  Button,
  Code,
  Group,
  Modal,
  Paper,
  ScrollArea,
  Select,
  Stack,
  Text,
  TextInput,
  Textarea,
} from "@mantine/core";
import { Check, Copy, Trash } from "@phosphor-icons/react";
import { api } from "../api";
import type { useVigilData } from "../hooks/useVigilData";
import { MarkdownLite } from "./MarkdownLite";

interface AppModalsProps {
  toast: (text: string, kind?: "ok" | "err") => void;
  data: ReturnType<typeof useVigilData>;
}

export function AppModals({ toast, data }: AppModalsProps) {
  const {
    overview,
    nodes,
    handleApiError,
    loadNodesAndTrust,
    loadOverview,
    askOpen,
    setAskOpen,
    askPrompt,
    setAskPrompt,
    askNode,
    setAskNode,
    askMessages,
    setAskMessages,
    askLoading,
    setAskLoading,
    addNodeOpen,
    setAddNodeOpen,
    newNodeName,
    setNewNodeName,
    newNodeCmd,
    setNewNodeCmd,
    newNodeWarning,
    setNewNodeWarning,
    copiedNodeCmd,
    setCopiedNodeCmd,
    addNodeLoading,
    setAddNodeLoading,
    addTrustOpen,
    setAddTrustOpen,
    trustScope,
    setTrustScope,
    trustMatch,
    setTrustMatch,
    trustNote,
    setTrustNote,
    addTrustLoading,
    setAddTrustLoading,
    cloudModalNode,
    setCloudModalNode,
    cloudProvider,
    setCloudProvider,
    cloudInstanceId,
    setCloudInstanceId,
    cloudSaving,
    setCloudSaving,
    confirmState,
    setConfirmState,
    confirmBusy,
    setConfirmBusy,
  } = data;

  const askEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (askOpen) {
      askEndRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
    }
  }, [askMessages, askOpen]);

  return (
    <>
      {/* Ask Modal */}
      <Modal
        opened={askOpen}
        onClose={() => setAskOpen(false)}
        title="Ask vigil (read-only)"
        size="lg"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            const q = askPrompt.trim();
            if (!q || askLoading) return;
            const targetNode = askNode || overview?.node_name || "local";
            setAskMessages((prev) => [...prev, { role: "user", text: q, node: targetNode }]);
            setAskPrompt("");
            setAskLoading(true);
            try {
              const res = await api("/api/ask", {
                method: "POST",
                body: { node_id: targetNode, prompt: q },
                timeoutMs: 120000,
              });
              setAskMessages((prev) => [
                ...prev,
                { role: "assistant", text: res.answer || "(empty response)", node: targetNode },
              ]);
            } catch (err) {
              handleApiError(err, "Ask failed");
              setAskMessages((prev) => [
                ...prev,
                { role: "assistant", text: "Request failed. Check provider settings and try again.", node: targetNode },
              ]);
            } finally {
              setAskLoading(false);
            }
          }}
        >
          <Stack gap="sm">
            <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
              <Select
                label="Target Node"
                aria-label="Target node for Ask vigil"
                data={Array.from(
                  new Set(
                    [overview?.node_name || "local", ...nodes.map((n) => String(n.id || n.name || "").trim())].filter(
                      Boolean
                    )
                  )
                ).map((id) => ({ value: id, label: id }))}
                value={askNode || overview?.node_name || "local"}
                onChange={(val) => setAskNode(val || overview?.node_name || "local")}
                allowDeselect={false}
                w={220}
              />
              {askMessages.length > 0 && (
                <Button
                  type="button"
                  variant="subtle"
                  color="gray"
                  size="xs"
                  leftSection={<Trash size={13} />}
                  onClick={() => setAskMessages([])}
                >
                  Clear history
                </Button>
              )}
            </Group>

            <Group gap={6} wrap="wrap">
              {[
                "Check disk & safe caches",
                "Any suspicious processes?",
                "Top urgent CVEs",
              ].map((chip) => (
                <Button
                  key={chip}
                  type="button"
                  variant="default"
                  size="xs"
                  onClick={() => setAskPrompt(chip)}
                >
                  {chip}
                </Button>
              ))}
            </Group>

            {askMessages.length > 0 && (
              <ScrollArea.Autosize mah={340} type="auto" offsetScrollbars>
                <Stack gap="xs">
                  {askMessages.map((msg, idx) => (
                    <Paper
                      key={`ask-msg-${idx}`}
                      p="sm"
                      style={{
                        background:
                          msg.role === "user" ? "var(--vigil-surface-2)" : "var(--vigil-surface)",
                      }}
                    >
                      <Group justify="space-between" mb={4}>
                        <Text size="xs" fw={600} c="dimmed">
                          {msg.role === "user" ? "You" : "vigil"}
                        </Text>
                        {msg.node && (
                          <Text size="xs" c="dimmed" className="mono">
                            {msg.node}
                          </Text>
                        )}
                      </Group>
                      {msg.role === "assistant" ? (
                        <MarkdownLite text={msg.text} />
                      ) : (
                        <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
                          {msg.text}
                        </Text>
                      )}
                    </Paper>
                  ))}
                  <div ref={askEndRef} />
                </Stack>
              </ScrollArea.Autosize>
            )}

            <Textarea
              aria-label="Ask vigil a question"
              placeholder="Why did RAM spike? What owns port 1080? (Enter to send, Shift+Enter for newline)"
              minRows={2}
              value={askPrompt}
              onChange={(e) => setAskPrompt(e.currentTarget.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  e.currentTarget.form?.requestSubmit();
                }
              }}
            />
            <Group justify="flex-end">
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={askLoading}
              >
                Ask
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Add Node Modal */}
      <Modal
        opened={addNodeOpen}
        onClose={() => {
          setAddNodeOpen(false);
          setNewNodeName("");
          setNewNodeCmd("");
          setNewNodeWarning("");
          setCopiedNodeCmd(false);
        }}
        title="Enroll Remote Node"
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!newNodeName.trim() || addNodeLoading) return;
            setNewNodeCmd("");
            setNewNodeWarning("");
            setCopiedNodeCmd(false);
            setAddNodeLoading(true);
            try {
              const res = await api("/api/nodes/token", { method: "POST", body: { name: newNodeName.trim() } });
              setNewNodeCmd(res.command || "");
              setNewNodeWarning(res.warning || "");
              setCopiedNodeCmd(false);
            } catch (err) {
              handleApiError(err, "Failed to generate join token");
            } finally {
              setAddNodeLoading(false);
            }
          }}
        >
          <Stack gap="sm">
            <TextInput
              label="Node Name"
              placeholder="vps-edge-01"
              value={newNodeName}
              onChange={(e) => setNewNodeName(e.currentTarget.value)}
              classNames={{ input: "mono" }}
            />
            {newNodeWarning && (
              <Text size="xs" style={{ color: "var(--vigil-warn)" }}>
                {newNodeWarning}
              </Text>
            )}
            {newNodeCmd && (
              <>
                <Group justify="space-between" align="center">
                  <Text size="xs" c="dimmed">Run on the remote server (15m one-time token):</Text>
                  <Button
                    type="button"
                    size="xs"
                    variant="default"
                    leftSection={copiedNodeCmd ? <Check size={13} /> : <Copy size={13} />}
                    onClick={async () => {
                      try {
                        if (navigator.clipboard?.writeText) {
                          await navigator.clipboard.writeText(newNodeCmd);
                        } else {
                          const ta = document.createElement("textarea");
                          ta.value = newNodeCmd;
                          ta.style.position = "fixed";
                          ta.style.opacity = "0";
                          document.body.appendChild(ta);
                          ta.select();
                          document.execCommand("copy");
                          document.body.removeChild(ta);
                        }
                        setCopiedNodeCmd(true);
                        toast("Join command copied", "ok");
                        setTimeout(() => setCopiedNodeCmd(false), 2000);
                      } catch {
                        toast("Failed to copy join command", "err");
                      }
                    }}
                  >
                    {copiedNodeCmd ? "Copied" : "Copy"}
                  </Button>
                </Group>
                <Code block>{newNodeCmd}</Code>
              </>
            )}
            <Group justify="flex-end">
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={addNodeLoading}
              >
                Generate Token
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Add Trust Rule Modal */}
      <Modal opened={addTrustOpen} onClose={() => setAddTrustOpen(false)} title="Add Trust Rule (30d TTL)">
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!trustMatch.trim() || addTrustLoading) return;
            setAddTrustLoading(true);
            try {
              await api("/api/trust", {
                method: "POST",
                body: { scope: trustScope, match_expr: trustMatch.trim(), note: trustNote.trim(), ttl_days: 30 },
              });
              setAddTrustOpen(false);
              toast("Trust rule saved", "ok");
              await loadNodesAndTrust();
            } catch (err) {
              handleApiError(err, "Failed to save trust rule");
            } finally {
              setAddTrustLoading(false);
            }
          }}
        >
          <Stack gap="sm">
            <TextInput label="Scope" value={trustScope} onChange={(e) => setTrustScope(e.currentTarget.value)} classNames={{ input: "mono" }} />
            <TextInput label="Match Expression" placeholder="443 or 100.64.0.10" value={trustMatch} onChange={(e) => setTrustMatch(e.currentTarget.value)} classNames={{ input: "mono" }} />
            <TextInput label="Note" placeholder="Why this is expected" value={trustNote} onChange={(e) => setTrustNote(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button
                type="submit"
                variant="filled"
                className="vigil-btn-primary"
                loading={addTrustLoading}
              >
                Save Rule
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Cloud Binding Modal */}
      <Modal
        opened={!!cloudModalNode}
        onClose={() => {
          if (!cloudSaving) setCloudModalNode(null);
        }}
        title={`Cloud Binding · ${cloudModalNode?.name || cloudModalNode?.id || ""}`}
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!cloudModalNode || cloudSaving) return;
            setCloudSaving(true);
            try {
              const prov = cloudProvider.trim().toLowerCase();
              const res = await api(
                `/api/nodes/${encodeURIComponent(cloudModalNode.id)}/cloud`,
                {
                  method: "PUT",
                  body: {
                    provider: prov,
                    instance_id: prov ? cloudInstanceId.trim() : "",
                  },
                }
              );
              if (typeof res?.audit_warning === "string" && res.audit_warning.trim()) {
                toast(`Cloud binding saved (audit warning: ${res.audit_warning.trim()})`, "err");
              } else {
                toast(prov ? `Cloud binding updated (${prov})` : "Cloud binding cleared", "ok");
              }
              setCloudModalNode(null);
              await Promise.all([loadNodesAndTrust(), loadOverview()]);
            } catch (err) {
              handleApiError(err, "Failed to update cloud binding");
            } finally {
              setCloudSaving(false);
            }
          }}
        >
          <Stack gap="sm">
            <Select
              label="Cloud Provider"
              aria-label="Cloud provider"
              data={[
                { label: "None (clear binding)", value: "" },
                { label: "Hetzner Cloud", value: "hetzner" },
                { label: "Proxmox VE", value: "proxmox" },
                { label: "Webhook", value: "webhook" },
              ]}
              value={cloudProvider}
              onChange={(v) => {
                const next = v || "";
                setCloudProvider(next);
                if (!next) setCloudInstanceId("");
              }}
              allowDeselect={false}
            />
            <TextInput
              label="Instance ID"
              placeholder={
                cloudProvider === "hetzner"
                  ? "12345678"
                  : cloudProvider === "proxmox"
                  ? "node-1/qemu/101"
                  : cloudProvider === "webhook"
                  ? "srv-01"
                  : "Select a provider first"
              }
              value={cloudInstanceId}
              disabled={!cloudProvider}
              required={Boolean(cloudProvider)}
              onChange={(e) => setCloudInstanceId(e.currentTarget.value)}
              classNames={{ input: "mono" }}
            />
            <Group justify="flex-end" gap="xs">
              <Button variant="default" disabled={cloudSaving} onClick={() => setCloudModalNode(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="filled" className="vigil-btn-primary" loading={cloudSaving}>
                {cloudProvider ? "Save Binding" : "Clear Binding"}
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {/* Confirm Modal */}
      <Modal
        opened={!!confirmState}
        onClose={() => {
          if (!confirmBusy) setConfirmState(null);
        }}
        closeOnClickOutside={!confirmBusy}
        closeOnEscape={!confirmBusy}
        withCloseButton={!confirmBusy}
        title={confirmState?.title || "Confirm"}
      >
        <Stack gap="md">
          <Text size="sm" c="dimmed">{confirmState?.body}</Text>
          {confirmState?.plan && (
            <div>
              <Text size="xs" fw={600} c="dimmed" mb={6}>Proposed Plan</Text>
              <Code block className="mono">{confirmState.plan}</Code>
            </div>
          )}
          <Group justify="flex-end" gap="xs">
            <Button variant="default" disabled={confirmBusy} onClick={() => setConfirmState(null)}>
              Cancel
            </Button>
            <Button
              variant="filled"
              color={confirmState?.danger === false ? undefined : "red"}
              className={confirmState?.danger === false ? "vigil-btn-primary" : undefined}
              loading={confirmBusy}
              onClick={async () => {
                if (confirmBusy) return;
                const fn = confirmState?.onConfirm;
                if (!fn) {
                  setConfirmState(null);
                  return;
                }
                setConfirmBusy(true);
                try {
                  await fn();
                  setConfirmState(null);
                } catch (err) {
                  handleApiError(err, "Action failed");
                } finally {
                  setConfirmBusy(false);
                }
              }}
            >
              {confirmState?.confirmLabel || "Execute"}
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
