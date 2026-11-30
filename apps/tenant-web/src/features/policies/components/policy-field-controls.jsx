import { Plus, X } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Switch } from "@/components/ui/switch.jsx";
import {
  MAX_DOMAINS,
  domainProblem,
  limitsOf,
  normalizeDomain,
  unitFor,
} from "../services/policy-mapper.js";

/**
 * The allowed-domains editor of the Access policy: type a domain, press Enter or "Add domain"; each domain is a chip with a remove button.
 * An empty list means ANY domain (the weakest value) and the control says so in words. The direction rules mirror the API for
 * explanation only: starting a list (from "any domain") or removing a domain tightens; adding a domain to a list that already limits
 * invitations, or emptying it, loosens and is offered only behind "I want to loosen a setting". The server decides.
 * @param {{ id: string, value: string[], baseline: string[], allowLoosen: boolean, onChange: (next: string[]) => void, hintId?: string, disabled?: boolean }} props
 */
export function DomainChipEditor({ id, value, baseline, allowLoosen, onChange, hintId, disabled }) {
  const [text, setText] = useState("");
  const [problem, setProblem] = useState(null);
  const limited = baseline.length > 0;

  const add = () => {
    const found = domainProblem(text, value);
    if (found) return setProblem(found);
    const domain = normalizeDomain(text);
    if (limited && !baseline.includes(domain) && !allowLoosen)
      return setProblem(
        "Adding a domain to a list that already limits invitations loosens the policy. Tick “I want to loosen a setting” first.",
      );
    onChange([...value, domain]);
    setText("");
    setProblem(null);
  };
  const remove = (domain) => {
    const next = value.filter((d) => d !== domain);
    if (limited && next.length === 0 && !allowLoosen)
      return setProblem(
        "Removing the last domain would let anyone be invited, which loosens the policy. Tick “I want to loosen a setting” first.",
      );
    onChange(next);
    setProblem(null);
  };
  const errorId = `${id}-error`;
  return (
    <div className="space-y-2">
      <div className="flex gap-2">
        <Input
          id={id}
          type="text"
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          placeholder="example.com"
          className="min-w-0"
          value={text}
          disabled={disabled}
          aria-invalid={problem ? true : undefined}
          aria-describedby={
            [hintId, problem ? errorId : null].filter(Boolean).join(" ") || undefined
          }
          onChange={(event) => {
            setText(event.target.value);
            setProblem(null);
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === ",") {
              event.preventDefault();
              add();
            }
          }}
        />
        <Button
          type="button"
          variant="secondary"
          onClick={add}
          disabled={disabled || text.trim() === "" || value.length >= MAX_DOMAINS}
        >
          <Plus aria-hidden="true" />
          Add domain
        </Button>
      </div>
      {problem ? (
        <p id={errorId} role="alert" className="text-xs text-status-danger">
          {problem}
        </p>
      ) : null}
      {value.length === 0 ? (
        <p className="text-sm" data-testid="domains-empty">
          <span className="font-medium">Any domain</span>
          <span className="text-muted-foreground">
            {" "}
            can be invited. Add a domain to limit invitations to those domains.
          </span>
        </p>
      ) : (
        <ul className="flex flex-wrap gap-1.5" aria-label="Allowed email domains">
          {value.map((domain) => (
            <li
              key={domain}
              className="inline-flex max-w-full items-center gap-1 rounded-sm border border-border-strong bg-card py-0.5 pr-0.5 pl-2 text-sm"
            >
              <span className="min-w-0 truncate font-mono text-xs">{domain}</span>
              <button
                type="button"
                className="inline-flex size-5 shrink-0 items-center justify-center rounded-sm text-muted-foreground outline-none hover:bg-secondary hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
                aria-label={`Remove ${domain}`}
                onClick={() => remove(domain)}
              >
                <X aria-hidden="true" className="size-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <p className="text-xs tabular-nums text-subtle-foreground">
        {value.length} / {MAX_DOMAINS} domains
      </p>
    </div>
  );
}

/**
 * A number that may also be "No limit" (a nullable ceiling: `null` is the weakest value). Switching to "No limit" is a loosening, so it
 * is offered only behind "I want to loosen a setting"; switching it off asks for a number.
 * @param {{ id: string, def: any, value: number | null | "", allowLoosen: boolean, onChange: (next: number | null | "") => void, hintId?: string, problem?: string | null }} props
 */
export function NullableCeilingControl({ id, def, value, allowLoosen, onChange, hintId, problem }) {
  const limits = limitsOf(def, allowLoosen);
  const noLimit = value === null;
  const label = def.nullLabel ?? "No limit";
  // from a number, "No limit" loosens; from "No limit", a number tightens
  const switchLocked = typeof def.baseline === "number" && !allowLoosen;
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2 sm:justify-end">
        <Switch
          id={`${id}-nolimit`}
          checked={noLimit}
          disabled={switchLocked}
          aria-label={label}
          onCheckedChange={(on) => onChange(on ? null : limits.max)}
        />
        <label htmlFor={`${id}-nolimit`} className="text-sm">
          {label}
        </label>
      </div>
      <div className="flex items-center gap-2 sm:justify-end">
        <Input
          id={id}
          type="number"
          inputMode="numeric"
          step={1}
          min={limits.min}
          max={limits.max}
          className="w-24 tabular-nums"
          value={noLimit ? "" : value}
          placeholder={noLimit ? "—" : undefined}
          disabled={noLimit}
          aria-invalid={problem ? true : undefined}
          aria-describedby={hintId}
          onChange={(event) =>
            onChange(event.target.value === "" ? "" : Number(event.target.value))
          }
        />
        <span className="w-16 text-left text-xs text-muted-foreground">
          {noLimit ? "" : unitFor(def.unit, Number(value))}
        </span>
      </div>
    </div>
  );
}
