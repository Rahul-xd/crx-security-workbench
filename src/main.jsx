import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { storageGet } from "./utils/safeStorage.js";
import "./index.css";
import App from "./App.jsx";

// CSP-safe synchronous theme initialization before React mounts (zero light/dark flash)
const initialTheme = storageGet("theme", "dark") === "light" ? "light" : "dark";
document.documentElement.dataset.theme = initialTheme;
document.documentElement.classList.toggle("dark", initialTheme === "dark");
const themeColorMeta = document.querySelector('meta[name="theme-color"]');
if (themeColorMeta) {
  themeColorMeta.setAttribute(
    "content",
    initialTheme === "light" ? "#f1f5f9" : "#0b1120"
  );
}

createRoot(document.getElementById("root")).render(
  <StrictMode>
    <App />
  </StrictMode>
);