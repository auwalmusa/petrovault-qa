import { ChevronDown } from "lucide-react";
import { useId, useState } from "react";
import { uuidPattern, wellPattern } from "../api/workbench";
import { useSession } from "../session/context";
import type { ResourceOption } from "../session/context";

interface Props {
  kind: "well" | "experiment";
  name: string;
  label?: string;
  manualLabel?: string;
  protocol?: "A" | "B";
  preferred?: readonly ResourceOption[];
  disabled?: boolean;
  compact?: boolean;
  onChange?: () => void;
}

export function LiveResourceField({ kind, name, label, manualLabel, protocol, preferred, disabled, compact, onChange }: Props) {
  const { wells, experiments, activeWell, activeExperiment } = useSession();
  const [manual, setManual] = useState(false);
  const [selection, setSelection] = useState<string | null>(null);
  const inputId = useId();
  const manualId = useId();
  const typeLabel = kind === "well" ? "Well" : "Experiment";
  const catalog = kind === "well" ? wells : experiments.filter((run) => !protocol || run.protocol === protocol)
    .map((run) => ({ id: run.id, label: run.experiment_name }));
  const options = preferred
    ? preferred.map((option) => catalog.find(({ id }) => id === option.id) ?? option)
    : catalog;
  const active = kind === "well" ? activeWell : activeExperiment?.id;
  const selected = selection ?? (options.find(({ id }) => id === active)?.id ?? "");

  return (
    <div className={`resource-field field ${compact ? "compact-field" : ""}`}>
      <label htmlFor={inputId}>{label ?? typeLabel}</label>
      <select id={inputId} className="session-input" name={manual ? undefined : name}
        disabled={disabled || manual || options.length === 0} required={!manual} value={selected}
        onChange={(event) => { setSelection(event.target.value); onChange?.(); }}>
        <option value="">{options.length ? `Select a ${typeLabel.toLowerCase()}` : `No ${typeLabel.toLowerCase()}s loaded`}</option>
        {options.map(({ id, label: optionLabel }) => (
          <option key={id} value={id}>{kind === "well" && optionLabel !== id ? `${optionLabel} (${id})` : optionLabel}</option>
        ))}
      </select>
      <button className="manual-toggle" type="button" aria-expanded={manual} aria-controls={manualId} disabled={disabled}
        onClick={() => { setManual(!manual); onChange?.(); }}>
        <ChevronDown size={14} aria-hidden="true" /> {manual ? "Use dropdown" : "Enter ID manually"}
      </button>
      <label id={manualId} className="field" hidden={!manual}>
        {manualLabel ?? `${typeLabel} ID`}
        <input name={manual ? name : undefined} className="session-input" pattern={kind === "well" ? wellPattern : uuidPattern}
          autoCapitalize="none" spellCheck={false} disabled={disabled || !manual} required={manual} onChange={onChange} />
      </label>
    </div>
  );
}
