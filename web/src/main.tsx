import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { MantineProvider } from "@mantine/core";
import "@mantine/core/styles.css";
import "@xyflow/react/dist/style.css";
import "./styles.css";
import { vigilCssVariablesResolver, vigilTheme } from "./theme";
import { App } from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <MantineProvider
      theme={vigilTheme}
      cssVariablesResolver={vigilCssVariablesResolver}
      defaultColorScheme="dark"
    >
      <App />
    </MantineProvider>
  </StrictMode>
);
