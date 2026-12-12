import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router";
import { LandingPage } from "./pages/LandingPage";
import { App } from "./App";
import { SessionProvider } from "./session/SessionProvider";
import "./styles.css";

const container = document.getElementById("root");
if (!container) {
  throw new Error("Workbench root element is missing.");
}

createRoot(container).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<LandingPage />} />
        <Route path="*" element={<SessionProvider><App /></SessionProvider>} />
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
