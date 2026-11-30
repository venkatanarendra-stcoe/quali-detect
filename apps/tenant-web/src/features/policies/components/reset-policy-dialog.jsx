import { RotateCcw } from "lucide-react";
import { useId, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button.jsx";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Textarea } from "@/components/ui/textarea.jsx";
import { useResetPolicy } from "../hooks/use-policies.js";
import { CHANGE_NOTE_MAX, changeNoteProblem } from "../schemas/change-note.js";
import { describePolicyError } from "../schemas/errors.js";
import { flattenValues, formatValue, sameValue } from "../services/policy-mapper.js";
import { POLICY_DOMAINS } from "../constants/index.js";

const defaultOf = (def) => def.floorDefault ?? (def.kind === "allowList" ? [] : null);

/**
 * What a reset would undo, in words: every stored value that differs from the platform default (the API stores only those).
 * @param {ReturnType<typeof import("../services/policy-mapper.js").toPolicyView>} view
 */
export function storedChanges(view) {
  const stored = flattenValues(view.stored);
  return view.fields
    .filter(
      (def) =>
        Object.hasOwn(stored, def.field) &&
        !sameValue(stored[def.field], defaultOf(def)) &&
        !(Array.isArray(stored[def.field]) && stored[def.field].length === 0),
    )
    .map((def) => ({
      field: def.field,
      label: def.label,
      from: formatValue(def, stored[def.field]),
      to: formatValue(def, defaultOf(def)),
    }));
}

/**
 * "Reset to defaults" (the way back from a policy). It is shown for the organization policy and for a workspace override; the confirm dialog
 * says plainly what will be undone and that a second administrator must approve it (the API answers 202 and nothing changes until then; a
 * one-administrator organization, or one without approval of administrator changes, applies it at once and records it).
 * @param {{ view: ReturnType<typeof import("../services/policy-mapper.js").toPolicyView>, workspaceId?: string | null, onRequest: (request: any) => void }} props
 */
export function ResetPolicyControl({ view, workspaceId = null, onRequest }) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const [touched, setTouched] = useState(false);
  const [error, setError] = useState(null);
  const domain = view.domain ?? "approval";
  const reset = useResetPolicy(workspaceId, domain);
  const noteId = useId();
  const changes = storedChanges(view);
  const nothing = !view.exists || Object.keys(view.stored).length === 0;
  const noteProblem = changeNoteProblem(note);
  const target = workspaceId
    ? `the override of ${view.workspaceName ?? "this workspace"}`
    : domain === "access"
      ? "the Access policy"
      : "the organization policy";
  const close = (next) => {
    setOpen(next);
    if (!next) {
      setNote("");
      setTouched(false);
      setError(null);
      reset.reset();
    }
  };
  const confirm = async (event) => {
    event.preventDefault();
    setTouched(true);
    if (noteProblem) return;
    setError(null);
    try {
      const result = await reset.mutateAsync({
        expectedVersion: view.version,
        changeNote: note.trim(),
      });
      if (result && typeof result.requestId === "string" && result.status === "pending") {
        close(false);
        onRequest(result);
        return;
      }
      toast.success(result?.changed === false ? "Nothing changed" : "Policy reset", {
        description:
          result?.changed === false
            ? "The policy was already at the platform defaults."
            : "The platform defaults apply to every new request and decision.",
      });
      close(false);
    } catch (caught) {
      setError(describePolicyError(caught, domain));
    }
  };
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogTrigger asChild>
        <Button type="button" variant="ghost" disabled={nothing} data-testid="policy-reset-open">
          <RotateCcw aria-hidden="true" />
          Reset to defaults
        </Button>
      </DialogTrigger>
      <DialogContent>
        <form onSubmit={confirm} noValidate className="space-y-4" aria-label="Reset the policy">
          <DialogHeader>
            <DialogTitle>
              Reset {workspaceId ? "this override" : "the policy"} to defaults?
            </DialogTitle>
            <DialogDescription>
              This sets every setting of {target} back to the platform default.
            </DialogDescription>
          </DialogHeader>
          {changes.length > 0 ? (
            <div className="space-y-1 text-sm">
              <p className="font-medium">These settings will be undone</p>
              <ul className="space-y-0.5 rounded-md border border-border bg-card px-3 py-2">
                {changes.map((c) => (
                  <li key={c.field} className="flex justify-between gap-3">
                    <span className="min-w-0">{c.label}</span>
                    <span className="shrink-0 tabular-nums text-muted-foreground">
                      {c.from} back to {c.to}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          <p className="text-sm text-muted-foreground" data-testid="policy-reset-approval-note">
            Going back to the defaults loosens the policy, so a second administrator must approve
            it. Nothing changes until they do. If no second administrator exists in this
            organization it applies at once and is recorded. {POLICY_DOMAINS[domain]?.resetEffect}
          </p>
          <div className="space-y-1.5">
            <Label htmlFor={noteId}>
              Change note <span className="text-muted-foreground">(required)</span>
            </Label>
            <Textarea
              id={noteId}
              rows={2}
              maxLength={CHANGE_NOTE_MAX + 50}
              value={note}
              aria-invalid={touched && noteProblem ? true : undefined}
              onChange={(event) => setNote(event.target.value)}
              onBlur={() => setTouched(true)}
            />
            <p
              role={touched && noteProblem ? "alert" : undefined}
              className={`text-xs ${touched && noteProblem ? "text-status-danger" : "text-subtle-foreground"}`}
            >
              {touched && noteProblem
                ? noteProblem
                : "Why you are going back to the defaults (5 to 500 characters). It appears in the version history."}
            </p>
          </div>
          {error ? (
            <p role="alert" className="text-sm text-status-danger">
              {error.text}
            </p>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => close(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={reset.isPending} data-testid="policy-reset-confirm">
              {reset.isPending ? "Sending…" : "Request reset"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
