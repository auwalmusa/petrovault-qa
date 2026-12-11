import { Layers3, LockKeyhole } from "lucide-react";
import { Navigate, NavLink, Route, Routes } from "react-router";
import { SessionControl } from "./session/SessionControl";
import { ContextStrip } from "./components/ContextStrip";
import { useSession } from "./session/context";
import { AuditLedgerPage } from "./pages/AuditLedgerPage";
import { CvShapComparatorPage } from "./pages/CvShapComparatorPage";
import { QaInspectorPage } from "./pages/QaInspectorPage";
import { WellLogViewerPage } from "./pages/WellLogViewerPage";
import { DemoAuditPage, DemoCvPage, DemoLogsPage, DemoQaPage } from "./pages/DemoWorkspaces";
import { WorkspaceView } from "./workspaces/WorkspaceView";
import { defaultWorkspace, workspaces } from "./workspaces/routes";

const pages = {
  "/ingest": QaInspectorPage,
  "/well-logs": WellLogViewerPage,
  "/experiments": CvShapComparatorPage,
  "/audit": AuditLedgerPage,
};
const demoPages = {
  "/ingest": DemoQaPage,
  "/well-logs": DemoLogsPage,
  "/experiments": DemoCvPage,
  "/audit": DemoAuditPage,
};

export function App() {
  const { mode, revision } = useSession();
  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">Skip to content</a>
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-icon"><Layers3 size={22} aria-hidden="true" /></span>
          <span>PetroVault-QA<small>Assurance workbench</small></span>
        </div>
        <nav className="workspace-nav" aria-label="Workspaces">
          {workspaces.map(({ path, label, icon: Icon }, index) => (
            <NavLink key={path} to={path} className="workspace-link" end>
              <Icon size={18} aria-hidden="true" className="shrink-0" />
              <span className="nav-index" aria-hidden="true">{index + 1}.</span>
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="rail-footer"><LockKeyhole size={16} aria-hidden="true" /> <span>Partition-scoped access</span></div>
      </aside>
      <div className="min-w-0">
        <header className="shell-head">
          <div className="topbar">
            <span className="topbar-title">Petrophysical assurance</span>
            <SessionControl />
          </div>
          <ContextStrip />
        </header>
        <main id="main-content" tabIndex={-1} className="workbench-main">
          <Routes key={`${mode}-${String(revision)}`}>
            {workspaces.map((workspace) => {
              const Page = (mode === "demo" ? demoPages : pages)[workspace.path];
              return (
                <Route key={workspace.path} path={workspace.path}
                  element={<WorkspaceView workspace={workspace}><Page /></WorkspaceView>}
                />
              );
            })}
            <Route path="*" element={<Navigate to={defaultWorkspace} replace />} />
          </Routes>
        </main>
      </div>
    </div>
  );
}
