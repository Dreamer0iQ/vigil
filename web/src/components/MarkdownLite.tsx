import { type ReactNode } from "react";
import { Code, Stack, Text } from "@mantine/core";

function renderInline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <Code key={`${keyPrefix}-c-${idx++}`} className="mono">
          {token.slice(1, -1)}
        </Code>
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(
        <Text key={`${keyPrefix}-b-${idx++}`} span fw={600}>
          {token.slice(2, -2)}
        </Text>
      );
    } else {
      nodes.push(token);
    }
    lastIndex = pattern.lastIndex;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

export function MarkdownLite({ text }: { text: string }) {
  const normalized = (text || "").replace(/\r\n/g, "\n");
  const segments = normalized.split(/(```[\s\S]*?```)/g);
  const blocks: ReactNode[] = [];

  segments.forEach((segment, segIdx) => {
    if (!segment) return;
    if (segment.startsWith("```") && segment.endsWith("```")) {
      const inner = segment.slice(3, -3).replace(/^[a-zA-Z0-9_-]*\n/, "");
      blocks.push(
        <Code key={`fence-${segIdx}`} block className="mono">
          {inner.trimEnd()}
        </Code>
      );
      return;
    }

    const lines = segment.split("\n");
    let ulItems: string[] = [];
    let olItems: string[] = [];
    let paraLines: string[] = [];

    const flushPara = (key: string) => {
      if (paraLines.length === 0) return;
      const joined = paraLines.join(" ").trim();
      if (joined) {
        blocks.push(
          <Text key={key} size="sm" style={{ lineHeight: 1.5, wordBreak: "break-word" }}>
            {renderInline(joined, key)}
          </Text>
        );
      }
      paraLines = [];
    };

    const flushUL = (key: string) => {
      if (ulItems.length === 0) return;
      blocks.push(
        <ul key={key} style={{ margin: 0, paddingLeft: 18 }}>
          {ulItems.map((item, i) => (
            <li key={`${key}-li-${i}`} style={{ marginBottom: 4 }}>
              <Text size="sm" style={{ lineHeight: 1.45, wordBreak: "break-word" }}>
                {renderInline(item, `${key}-li-${i}`)}
              </Text>
            </li>
          ))}
        </ul>
      );
      ulItems = [];
    };

    const flushOL = (key: string) => {
      if (olItems.length === 0) return;
      blocks.push(
        <ol key={key} style={{ margin: 0, paddingLeft: 20 }}>
          {olItems.map((item, i) => (
            <li key={`${key}-li-${i}`} style={{ marginBottom: 4 }}>
              <Text size="sm" style={{ lineHeight: 1.45, wordBreak: "break-word" }}>
                {renderInline(item, `${key}-li-${i}`)}
              </Text>
            </li>
          ))}
        </ol>
      );
      olItems = [];
    };

    lines.forEach((raw, lineIdx) => {
      const trimmed = raw.trim();
      if (!trimmed) {
        flushPara(`p-${segIdx}-${lineIdx}`);
        flushUL(`ul-${segIdx}-${lineIdx}`);
        flushOL(`ol-${segIdx}-${lineIdx}`);
        return;
      }
      const headingMatch = trimmed.match(/^(#{1,3})\s+(.*)$/);
      if (headingMatch) {
        flushPara(`p-${segIdx}-${lineIdx}`);
        flushUL(`ul-${segIdx}-${lineIdx}`);
        flushOL(`ol-${segIdx}-${lineIdx}`);
        const level = headingMatch[1].length;
        blocks.push(
          <Text
            key={`h-${segIdx}-${lineIdx}`}
            size={level === 1 ? "md" : "sm"}
            fw={600}
            mt={2}
            style={{ lineHeight: 1.35 }}
          >
            {renderInline(headingMatch[2], `h-${segIdx}-${lineIdx}`)}
          </Text>
        );
        return;
      }
      const ulMatch = trimmed.match(/^[-*]\s+(.*)$/);
      if (ulMatch) {
        flushPara(`p-${segIdx}-${lineIdx}`);
        flushOL(`ol-${segIdx}-${lineIdx}`);
        ulItems.push(ulMatch[1]);
        return;
      }
      const olMatch = trimmed.match(/^\d+\.\s+(.*)$/);
      if (olMatch) {
        flushPara(`p-${segIdx}-${lineIdx}`);
        flushUL(`ul-${segIdx}-${lineIdx}`);
        olItems.push(olMatch[1]);
        return;
      }
      flushUL(`ul-${segIdx}-${lineIdx}`);
      flushOL(`ol-${segIdx}-${lineIdx}`);
      paraLines.push(trimmed);
    });

    flushPara(`p-${segIdx}-end`);
    flushUL(`ul-${segIdx}-end`);
    flushOL(`ol-${segIdx}-end`);
  });

  return <Stack gap={8}>{blocks}</Stack>;
}
