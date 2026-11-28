import { KeyRound, X } from "lucide-react";
import { useRef, useState } from "react";
import type { SubmitEvent } from "react";
import { useSession } from "./context";

export function SessionControl() {
  const { partitionId, startSession, endSession } = useSession();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const [error, setError] = useState<string | null>(null);

  function resetForm() {
    formRef.current?.reset();
    setError(null);
  }

  function submitSession(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const token = form.get("accessToken");
    const partition = form.get("partitionId");
    if (typeof token !== "string" || typeof partition !== "string") {
      return;
    }

    const validationError = startSession({
      accessToken: token.trim(),
      partitionId: partition.trim(),
    });
    if (validationError) {
      setError(validationError);
      return;
    }
    resetForm();
    dialogRef.current?.close();
  }

  return (
    <>
      <div className="flex min-w-0 items-center gap-3">
        <span className="partition-status" role="status" title={partitionId ?? undefined}>
          <span className="partition-dot" data-active={partitionId !== null} aria-hidden="true" />
          <span className="truncate">{partitionId ?? "No active partition"}</span>
        </span>
        <button
          className="button button-secondary shrink-0"
          type="button"
          aria-haspopup="dialog"
          onClick={() => dialogRef.current?.showModal()}
        >
          <KeyRound size={15} aria-hidden="true" />
          Session
        </button>
      </div>
      <dialog
        ref={dialogRef}
        className="session-dialog"
        aria-labelledby="session-title"
        aria-describedby="session-description"
        onClose={resetForm}
      >
        <div className="flex items-center justify-between gap-4">
          <h2 id="session-title" className="text-xl font-semibold">Workbench session</h2>
          <button
            className="icon-button"
            type="button"
            aria-label="Close session settings"
            onClick={() => dialogRef.current?.close()}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <p id="session-description" className="mt-2 text-sm leading-relaxed text-muted">
          Enter an access token from your PetroVault issuer and its data partition ID.
          Refreshing this page clears the session.
        </p>
        <form ref={formRef} className="mt-5 grid gap-4" autoComplete="off" onSubmit={submitSession}>
          <label className="grid gap-1.5 text-sm font-medium">
            Data partition ID
            <input
              className="session-input"
              name="partitionId"
              type="text"
              defaultValue={partitionId ?? ""}
              autoCapitalize="none"
              spellCheck={false}
              required
            />
          </label>
          <label className="grid gap-1.5 text-sm font-medium">
            Access token
            <input className="session-input" name="accessToken" type="password" required />
          </label>
          {error && <p className="text-sm text-red-700" role="alert">{error}</p>}
          <div className="mt-1 flex flex-wrap justify-end gap-2">
            {partitionId && (
              <button
                className="button button-secondary"
                type="button"
                onClick={() => {
                  endSession();
                  resetForm();
                  dialogRef.current?.close();
                }}
              >
                Clear session
              </button>
            )}
            <button className="button button-primary" type="submit">Set session</button>
          </div>
        </form>
      </dialog>
    </>
  );
}
