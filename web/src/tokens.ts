// Verified WCAG 2.1 AA contrast tokens shared between Mantine theme and CSS.
export const VIGIL_WCAG_TOKENS = {
  light: {
    canvas: "#ffffff",
    surface: "#fafafa",
    text: "#111113",
    dimmed: "#52525b",
    ok: "#15803d",
    warn: "#b45309",
    crit: "#b91c1c",
    info: "#0369a1",
  },
  dark: {
    canvas: "#000000",
    surface: "#09090b",
    text: "#ededed",
    dimmed: "#a1a1aa",
    ok: "#22c55e",
    warn: "#f5a623",
    crit: "#ef4444",
    info: "#3b82f6",
  },
} as const;
