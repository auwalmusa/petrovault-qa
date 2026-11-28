import { Layers3 } from "lucide-react";
import { Navigate, NavLink, Route, Routes } from "react-router";
import { SessionControl } from "./session/SessionControl";
import { useSession } from "./session/context";
import { AuditLedgerPage } from "./pages/AuditLedgerPage";
import { CvShapComparatorPage } from "./pages/CvShapComparatorPage";
import { QaInspectorPage } from "./pages/QaInspectorPage";
import { WellLogViewerPage } from "./pages/WellLogViewerPage";
import { WorkspaceView } from "./workspaces/WorkspaceView";
import { defaultWorkspace, workspaces } from "./workspaces/routes";

const pages = {
  "/ingest": QaInspectorPage,
  "/well-logs": WellLogViewerPage,
  "/experiments": CvShapComparatorPage,
  "/audit": AuditLedgerPage,
};

export function App() {
  const { revision } = useSession();
  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">Skip to content</a>
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-icon"><Layers3 size={22} aria-hidden="true" /></span>
          <span>PetroVault-QA</span>
        </div>
        <nav className="workspace-nav" aria-label="Workspaces">
          {workspaces.map(({ path, label, icon: Icon }) => (
            <NavLink key={path} to={path} className="workspace-link" end>
              <Icon size={18} aria-hidden="true" className="shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </aside>
      <div className="min-w-0">
        <header className="topbar">
          <span className="hidden text-sm font-semibold sm:block">Workbench</span>
          <SessionControl />
        </header>
        <main id="main-content" tabIndex={-1} className="px-4 py-7 sm:px-8 sm:py-10 xl:px-12">
          <Routes key={revision}>
            {workspaces.map((workspace) => {
              const Page = pages[workspace.path];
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
