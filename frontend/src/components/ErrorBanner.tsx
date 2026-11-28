import { CircleAlert } from "lucide-react";
import type { Notice } from "../api/workbench";

export function ErrorBanner({ error }: { error: Notice | null }) {
  if (!error) return null;
  return (
    <div className="notice notice-error mt-3" role="alert">
      <CircleAlert size={19} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div className="min-w-0 break-words">
        {error.code && <p className="font-mono text-xs font-semibold">{error.code}</p>}
        <p className="font-semibold">{error.message}</p>
        {error.details && error.details.length > 0 && (
          <ul className="mt-1 list-disc pl-5">
            {error.details.map(({ field, issue }, index) => <li key={index}><strong>{field}</strong> · {issue}</li>)}
          </ul>
        )}
        {error.requestId && <p className="mt-2 text-xs">Request ID <code>{error.requestId}</code></p>}
      </div>
    </div>
  );
}
