import type { ReactNode } from "react";
import type { Workspace } from "./routes";

export function WorkspaceView({ workspace, children }: { workspace: Workspace; children: ReactNode }) {
  const Icon = workspace.icon;

  return (
    <article className="mx-auto w-full max-w-6xl">
      <header className="workspace-header flex items-start gap-4 sm:items-center">
        <span className="workspace-icon"><Icon size={24} aria-hidden="true" /></span>
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">{workspace.title}</h1>
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted sm:text-base">{workspace.description}</p>
        </div>
      </header>
      {children}
    </article>
  );
}
