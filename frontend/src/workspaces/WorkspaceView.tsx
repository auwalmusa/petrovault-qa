import type { ReactNode } from "react";
import type { Workspace } from "./routes";
import { DemoWellPicker } from "../pages/DemoWorkspaces";
import { useSession } from "../session/context";

export function WorkspaceView({ workspace, children }: { workspace: Workspace; children: ReactNode }) {
  const Icon = workspace.icon;
  const { mode } = useSession();

  return (
    <article className="mx-auto w-full max-w-[90rem]">
      <header className="workspace-header">
        <span className="workspace-icon"><Icon size={24} aria-hidden="true" /></span>
        <div className="min-w-0">
          <h1>{workspace.title}</h1>
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted">{workspace.description}</p>
        </div>
        {mode === "demo" && workspace.path !== "/ingest" && <DemoWellPicker />}
      </header>
      {children}
    </article>
  );
}
