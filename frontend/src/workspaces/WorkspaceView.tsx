import type { Workspace } from "./routes";

export function WorkspaceView({ workspace }: { workspace: Workspace }) {
  const Icon = workspace.icon;

  return (
    <article className="mx-auto w-full max-w-6xl">
      <header className="workspace-header">
        <span className="workspace-icon"><Icon size={24} aria-hidden="true" /></span>
        <h1 className="mt-5 max-w-3xl text-3xl font-semibold tracking-tight sm:text-4xl">
          {workspace.title}
        </h1>
        <p className="mt-3 max-w-2xl text-base leading-relaxed text-muted">{workspace.description}</p>
      </header>
      <section className="workspace-panel" aria-labelledby="workspace-preview-title">
        <div className="border-b border-line px-5 py-4 sm:px-7">
          <h2 id="workspace-preview-title" className="text-base font-semibold">Workspace preview</h2>
          <p className="mt-1 text-sm text-muted">These tools are planned for T-17.</p>
        </div>
        <ul className="grid divide-y divide-line lg:grid-cols-3 lg:divide-x lg:divide-y-0">
          {workspace.features.map((feature) => (
            <li key={feature.title} className="px-5 py-5 sm:px-7">
              <h3 className="text-sm font-semibold">{feature.title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-muted">{feature.description}</p>
            </li>
          ))}
        </ul>
      </section>
    </article>
  );
}
