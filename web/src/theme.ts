import { createTheme, CSSVariablesResolver, MantineColorsTuple } from "@mantine/core";
import { VIGIL_WCAG_TOKENS } from "./tokens";

export const vigilCssVariablesResolver: CSSVariablesResolver = () => ({
  variables: {},
  light: {
    "--mantine-color-dimmed": VIGIL_WCAG_TOKENS.light.dimmed,
  },
  dark: {
    "--mantine-color-dimmed": VIGIL_WCAG_TOKENS.dark.dimmed,
  },
});

const vigilDark: MantineColorsTuple = [
  "#ededed", // 0 - primary text
  "#d4d4d8", // 1
  "#a1a1aa", // 2 - secondary text
  "#71717a", // 3 - subtle/muted
  "#232328", // 4 - hairline border
  "#141417", // 5 - hover / subtle surface
  "#09090b", // 6 - card surface
  "#000000", // 7 - canvas background
  "#000000", // 8
  "#000000", // 9
];

export const vigilTheme = createTheme({
  primaryColor: "gray",
  primaryShade: { light: 6, dark: 5 },
  defaultRadius: "sm",
  fontFamily:
    'Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif',
  fontFamilyMonospace:
    'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
  colors: {
    dark: vigilDark,
  },
  components: {
    Paper: {
      defaultProps: {
        withBorder: true,
        radius: "md",
      },
    },
    Badge: {
      defaultProps: {
        radius: "sm",
        size: "xs",
        variant: "light",
      },
    },
    Button: {
      defaultProps: {
        radius: "sm",
        size: "xs",
      },
    },
    ActionIcon: {
      defaultProps: {
        radius: "sm",
      },
    },
    TextInput: {
      defaultProps: { size: "xs", radius: "sm" },
    },
    PasswordInput: {
      defaultProps: { size: "xs", radius: "sm" },
    },
    NumberInput: {
      defaultProps: { size: "xs", radius: "sm" },
    },
    Select: {
      defaultProps: { size: "xs", radius: "sm" },
    },
    SegmentedControl: {
      defaultProps: { size: "xs", radius: "sm" },
    },
    Menu: {
      defaultProps: {
        radius: "md",
        shadow: "sm",
        withinPortal: true,
      },
    },
    Table: {
      defaultProps: {
        verticalSpacing: "sm",
        horizontalSpacing: "md",
        highlightOnHover: true,
      },
    },
  },
});
