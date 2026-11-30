import { CircleCheck, CircleX, Loader2 } from "lucide-react";
import { Fragment, useEffect, useId, useMemo, useRef, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Switch } from "@/components/ui/switch.jsx";
import { Textarea } from "@/components/ui/textarea.jsx";
import { useNotifyPendingApproval } from "@/features/admin-changes/hooks/use-pending-approval.js";
import { FIELD_META, POLICY_MESSAGES, notEnforcedChangedText } from "../constants/index.js";
import { useSavePolicy, useValidatePolicy } from "../hooks/use-policies.js";
import { CHANGE_NOTE_MAX, changeNoteProblem } from "../schemas/change-note.js";
import { describePolicyError } from "../schemas/errors.js";
import {
  directionOf,
  limitsOf,
  sameValue,
  toPutValues,
  unitFor,
} from "../services/policy-mapper.js";
import { DomainChipEditor, NullableCeilingControl } from "./policy-field-controls.jsx";
import {
  Banner,
  InfoNote,
  NotAvailableYet,
  NotEnforcedBadge,
  NotEnforcedLine,
  RequestCreated,
} from "./policy-bits.jsx";
import { ResetPolicyControl } from "./reset-policy-dialog.jsx";

/** The text under a control: what is allowed in the direction the person may go without a second administrator. */
function directionHint(def, allowLoosen) {
  if (def.isList) {
    if (def.baseline.length === 0)
      return "Empty means any domain. Adding a domain limits invitations to those domains.";
    return allowLoosen
      ? "Adding a domain or clearing the list loosens the policy and needs a second administrator."
      : `You can remove domains. ${POLICY_MESSAGES.loosenLocked}: adding a domain or clearing the list.`;
  }
  if (def.isNullable) {
    const { min, max } = limitsOf(def, allowLoosen);
    const unit = (n) => unitFor(def.unit, n);
    if (def.baseline === null)
      return `No limit today. Set a number between ${min} and ${max} ${unit(max)} to limit it. Going back to no limit later needs a second administrator.`;
    return allowLoosen
      ? `Between ${min} and ${max} ${unit(max)}, or no limit. Going the weaker way needs a second administrator.`
      : `Can only be lowered, to at least ${min} ${unit(min)}. Switching to no limit loosens the policy and needs a second administrator.`;
  }
  if (def.isBoolean) {
    if (def.baseline === true)
      return allowLoosen ? "Turning this off loosens the policy." : POLICY_MESSAGES.loosenLocked;
    return "Can be turned on. Turning it off later needs a second administrator.";
  }
  const { min, max } = limitsOf(def, allowLoosen);
  const unit = (n) => unitFor(def.unit, n);
  if (allowLoosen)
    return `Between ${min} and ${max} ${unit(max)}. Going the weaker way needs a second administrator.`;
  const bound = def.kind === "ceiling" ? min : max;
  if (min === max)
    return `Already at the strictest value the platform allows. ${POLICY_MESSAGES.loosenLocked}`;
  return `${def.kind === "ceiling" ? "Can only be lowered, to at least" : "Can only be raised, to at most"} ${bound} ${unit(bound)}. ${POLICY_MESSAGES.loosenLocked}`;
}

function GroupHeading({ children }) {
  return (
    <h3 className="pt-3 pb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">
      {children}
    </h3>
  );
}

function FieldRow({ def, value, onChange, allowLoosen, problem }) {
  const id = useId();
  const hintId = `${id}-hint`;
  const direction = def.editable ? directionOf(def, value) : "same";
  const hint = def.editable ? directionHint(def, allowLoosen) : null;
  const limits = def.editable && !def.isBoolean ? limitsOf(def, allowLoosen) : null;
  const locked = !def.editable;
  return (
    <div
      className={`grid gap-2 py-3 sm:gap-4 ${def.isList ? "sm:grid-cols-[minmax(0,1fr)_20rem]" : "sm:grid-cols-[minmax(0,1fr)_14rem]"}`}
      data-field={def.field}
      data-not-enforced={def.notEnforced ? "true" : undefined}
    >
      <div className="min-w-0 space-y-0.5">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <Label htmlFor={id}>{def.label}</Label>
          {def.notEnforced ? <NotEnforcedBadge /> : null}
        </div>
        <p className="text-xs text-muted-foreground">{def.help}</p>
        {def.notEnforced ? <NotEnforcedLine copy={def.notEnforcedCopy} /> : null}
        {def.notEnforced && def.note && def.note !== def.notEnforcedCopy ? (
          <p className="text-xs text-muted-foreground">{def.note}</p>
        ) : null}
        {hint ? (
          <p id={hintId} className="text-xs text-subtle-foreground">
            {hint}
          </p>
        ) : null}
        {problem ? (
          <p role="alert" className="text-xs text-status-danger">
            {problem}
          </p>
        ) : null}
      </div>
      <div
        className={`space-y-1 sm:justify-self-end sm:text-right ${def.isList ? "sm:w-full sm:text-left" : ""}`}
      >
        {def.isList ? (
          <DomainChipEditor
            id={id}
            value={value}
            baseline={def.baseline}
            allowLoosen={allowLoosen}
            onChange={onChange}
            hintId={hintId}
            disabled={locked}
          />
        ) : def.isNullable ? (
          <NullableCeilingControl
            id={id}
            def={def}
            value={value}
            allowLoosen={allowLoosen}
            onChange={onChange}
            hintId={hintId}
            problem={problem}
          />
        ) : def.isBoolean ? (
          <div className="flex items-center gap-2 sm:justify-end">
            <Switch
              id={id}
              checked={value === true}
              disabled={locked || (!allowLoosen && def.baseline === true)}
              onCheckedChange={onChange}
              aria-describedby={hint ? hintId : undefined}
            />
            <span className="text-sm">{value ? "Required" : "Not required"}</span>
          </div>
        ) : (
          <div className="flex items-center gap-2 sm:justify-end">
            <Input
              id={id}
              type="number"
              inputMode="numeric"
              step={1}
              min={limits?.min}
              max={limits?.max}
              className="w-24 tabular-nums"
              value={value}
              disabled={locked}
              aria-invalid={problem ? true : undefined}
              aria-describedby={hint ? hintId : undefined}
              onChange={(event) => {
                const next = event.target.value === "" ? "" : Number(event.target.value);
                onChange(next);
              }}
            />
            <span className="w-16 text-left text-xs text-muted-foreground">
              {unitFor(def.unit, Number(value))}
            </span>
          </div>
        )}
        {locked && def.supported !== true ? <NotAvailableYet reason={def.lockedReason} /> : null}
        {locked && def.supported === true ? (
          <p className="text-xs text-muted-foreground">{def.lockedReason}</p>
        ) : null}
        {direction === "looser" ? (
          <p className="text-xs font-medium text-status-warning">Loosens the policy</p>
        ) : null}
      </div>
    </div>
  );
}

/** The dry-run answer in words (`POST /policies/approval/validate`). */
function ValidationResult({ result, error, domain, notEnforcedCount = 0 }) {
  if (error) {
    const { text } = describePolicyError(error, domain);
    return (
      <p role="alert" className="flex items-start gap-1.5 text-sm text-status-danger">
        <CircleX aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
        {text}
      </p>
    );
  }
  if (!result) return null;
  if (!result.valid) {
    return (
      <ul role="alert" className="space-y-1 text-sm">
        {result.errors.map((e) => (
          <li key={e.code} className="flex items-start gap-1.5 text-status-danger">
            <CircleX aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
            {
              describePolicyError(
                { ...e, name: "ApiError", status: 422, details: e.details ?? {} },
                domain,
              ).text
            }
          </li>
        ))}
      </ul>
    );
  }
  const names = (fields) => fields.map((f) => FIELD_META[f]?.label ?? f).join(", ");
  return (
    <div role="status" className="space-y-1 text-sm">
      <p className="flex items-start gap-1.5">
        <CircleCheck aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-status-success" />
        <span>
          <span className="font-medium">This change is valid.</span>{" "}
          {!result.changed
            ? "Nothing would change."
            : result.relaxation
              ? "It loosens the policy: submitting files a request for a second administrator and changes nothing yet."
              : "It only tightens the policy: submitting applies it at once."}
        </span>
      </p>
      {result.versionMatches === false ? (
        <p className="text-status-warning">{POLICY_MESSAGES.stale}</p>
      ) : null}
      {notEnforcedCount > 0 ? (
        <p className="text-status-warning" data-testid="not-enforced-changed">
          {notEnforcedChangedText(notEnforcedCount)}
        </p>
      ) : null}
      {result.tightened?.length > 0 ? (
        <p className="text-muted-foreground">Tighter: {names(result.tightened)}.</p>
      ) : null}
      {result.relaxed?.length > 0 ? (
        <p className="text-muted-foreground">Looser: {names(result.relaxed)}.</p>
      ) : null}
      {result.effective?.clamped?.length > 0 ? (
        <p className="text-status-warning">
          A stored value is weaker than the platform allows and would be repaired:{" "}
          {names(result.effective.clamped)}.
        </p>
      ) : null}
    </div>
  );
}

/**
 * The editor of one scope's Approval policy (T-61 for the organization, T-63 for a workspace override). Strengthen-only: a numeric
 * ceiling can only go DOWN, a minimum only UP and a switch only off to on; loosening is offered as a REQUEST behind an explicit choice
 * (the API answers 202 and a second administrator decides). It sends every editable field at its edited value because the API replaces
 * the stored values; the API decides what counts as a relaxation, this form only mirrors it for explanation.
 * `onWarnings` receives the `warnings` of a save that turned the review-and-approve rule on (the roles that already combine the two); the
 * page owns it because the editor remounts when the version moves.
 * @param {{ view: ReturnType<typeof import("../services/policy-mapper.js").toPolicyView>, workspaceId?: string | null, onReload: () => void, onWarnings?: (warnings: any) => void }} props
 */
export function PolicyEditor({ view, workspaceId = null, onReload, onWarnings }) {
  const baseline = useMemo(
    () => Object.fromEntries(view.fields.map((def) => [def.field, def.baseline])),
    [view],
  );
  const [edited, setEdited] = useState(baseline);
  const [allowLoosen, setAllowLoosen] = useState(false);
  const [note, setNote] = useState("");
  const [noteTouched, setNoteTouched] = useState(false);
  const [request, setRequest] = useState(null);
  const [saveError, setSaveError] = useState(null);
  const domain = view.domain ?? "approval";
  const validate = useValidatePolicy(workspaceId, domain);
  const save = useSavePolicy(workspaceId, domain);
  const notifyPending = useNotifyPendingApproval();
  const requestRef = useRef(null);
  // the state of a created request is at the top of a long form: bring it into view
  useEffect(() => {
    if (request) requestRef.current?.scrollIntoView({ block: "start", behavior: "smooth" });
  }, [request]);
  const noteId = useId();
  const loosenId = useId();

  const editable = view.fields.filter((def) => def.editable);
  const problems = Object.fromEntries(
    editable.map((def) => {
      const value = edited[def.field];
      if (def.isBoolean || def.isList) return [def.field, null];
      if (def.isNullable && value === null) return [def.field, null];
      const { min, max } = limitsOf(def, allowLoosen);
      if (!Number.isInteger(value)) return [def.field, "Enter a whole number."];
      if (value < min || value > max)
        return [def.field, `Enter a value between ${min} and ${max}.`];
      return [def.field, null];
    }),
  );
  const hasProblem = Object.values(problems).some(Boolean);
  const dirty = editable.some((def) => !sameValue(edited[def.field], def.baseline));
  const notEnforcedCount = editable.filter(
    (def) => def.notEnforced && !sameValue(edited[def.field], def.baseline),
  ).length;
  const loosens = editable.some((def) => directionOf(def, edited[def.field]) === "looser");
  const noteProblem = changeNoteProblem(note);
  const body = () => ({ values: toPutValues(view, edited), expectedVersion: view.version });

  const reset = () => {
    setEdited(baseline);
    setAllowLoosen(false);
    setNote("");
    setNoteTouched(false);
    setSaveError(null);
    validate.reset();
  };
  const change = (field, value) => {
    setEdited((current) => ({ ...current, [field]: value }));
    setSaveError(null);
    validate.reset();
  };
  const toggleLoosen = (on) => {
    setAllowLoosen(on);
    if (!on)
      setEdited((current) =>
        Object.fromEntries(
          Object.entries(current).map(([field, value]) => {
            const def = view.fields.find((f) => f.field === field);
            return [
              field,
              def?.editable && directionOf(def, value) === "looser" ? def.baseline : value,
            ];
          }),
        ),
      );
    validate.reset();
  };

  const check = () =>
    validate.mutate({ ...body(), ...(noteProblem ? {} : { changeNote: note.trim() }) });
  const submit = async (event) => {
    event.preventDefault();
    setNoteTouched(true);
    if (!dirty || hasProblem || noteProblem) return;
    setSaveError(null);
    try {
      const result = await save.mutateAsync({ ...body(), changeNote: note.trim() });
      if (result && typeof result.requestId === "string" && result.status === "pending") {
        setRequest(result);
        notifyPending(result.requestId);
        reset();
        return;
      }
      if (result?.warnings?.reviewApproveRoles) onWarnings?.(result.warnings);
      toast.success(result?.changed === false ? "Nothing changed" : "Policy saved", {
        description:
          result?.changed === false
            ? "The policy already had these values."
            : `${
                domain === "access"
                  ? "The enforced settings apply to new invitations and assignments."
                  : "The new policy applies to every new request and decision."
              }${notEnforcedCount > 0 ? ` ${notEnforcedChangedText(notEnforcedCount)}` : ""}`,
      });
      reset();
    } catch (error) {
      setSaveError(describePolicyError(error, domain));
    }
  };

  const stale = saveError?.kind === "stale";
  const unavailable = view.fields.filter((def) => !def.editable);
  // the Access screens list every setting under its heading, in screen order; Approval lists the editable ones first
  const headed = domain === "access";
  const ordered = headed ? view.fields : [...editable, ...unavailable];
  return (
    <form onSubmit={submit} noValidate className="space-y-4" aria-label="Edit the policy">
      {request ? (
        <div ref={requestRef}>
          <RequestCreated request={request} onDismiss={() => setRequest(null)} />
        </div>
      ) : null}
      {stale ? (
        <Banner
          actions={
            <Button size="sm" variant="secondary" onClick={onReload}>
              Reload
            </Button>
          }
        >
          {POLICY_MESSAGES.stale}
        </Banner>
      ) : null}
      <InfoNote>
        {workspaceId
          ? "A workspace can only be stricter than the organization. Tightening applies at once."
          : "Tightening applies at once. Loosening files a request that a second administrator must approve."}
      </InfoNote>

      <div className="divide-y divide-border rounded-md border border-border bg-card px-3">
        {ordered.map((def, index) => (
          <Fragment key={def.field}>
            {headed && def.group !== ordered[index - 1]?.group ? (
              <GroupHeading>{def.group}</GroupHeading>
            ) : null}
            <FieldRow
              def={def}
              value={def.editable ? edited[def.field] : def.baseline}
              allowLoosen={def.editable ? allowLoosen : false}
              problem={def.editable ? problems[def.field] : null}
              onChange={def.editable ? (value) => change(def.field, value) : () => {}}
            />
          </Fragment>
        ))}
        {view.reserved.map((r) => (
          <Fragment key={r.field}>
            {headed && r.group !== ordered.at(-1)?.group ? (
              <GroupHeading>{r.group}</GroupHeading>
            ) : null}
            <div className="grid gap-2 py-3 sm:grid-cols-[minmax(0,1fr)_14rem] sm:gap-4">
              <div className="min-w-0 space-y-0.5">
                <Label htmlFor={`reserved-${r.field}`}>{r.label}</Label>
                <p className="text-xs text-muted-foreground">{r.help}</p>
              </div>
              <div className="space-y-1 sm:justify-self-end sm:text-right">
                <div className="flex items-center gap-2 sm:justify-end">
                  <Switch id={`reserved-${r.field}`} checked={false} disabled />
                  <span className="text-sm">Not required</span>
                </div>
                <NotAvailableYet reason={r.reason} />
              </div>
            </div>
          </Fragment>
        ))}
      </div>

      <div className="flex items-start gap-2 text-sm">
        <input
          id={loosenId}
          type="checkbox"
          className="mt-0.5 size-4 accent-[var(--foreground)]"
          checked={allowLoosen}
          aria-describedby={`${loosenId}-hint`}
          onChange={(event) => toggleLoosen(event.target.checked)}
        />
        <div>
          <label htmlFor={loosenId} className="font-medium">
            I want to loosen a setting
          </label>
          <p id={`${loosenId}-hint`} className="text-xs text-muted-foreground">
            {POLICY_MESSAGES.loosenOffer}
          </p>
        </div>
      </div>
      {loosens ? <Banner role="status">{POLICY_MESSAGES.loosenNotice}</Banner> : null}
      {notEnforcedCount > 0 ? (
        <Banner role="status">
          <span data-testid="not-enforced-live">{notEnforcedChangedText(notEnforcedCount)}</span>
        </Banner>
      ) : null}

      <div className="space-y-1.5">
        <Label htmlFor={noteId}>
          Change note <span className="text-muted-foreground">(required)</span>
        </Label>
        <Textarea
          id={noteId}
          rows={2}
          maxLength={CHANGE_NOTE_MAX + 50}
          value={note}
          aria-invalid={noteTouched && noteProblem ? true : undefined}
          onChange={(event) => {
            setNote(event.target.value);
            validate.reset();
          }}
          onBlur={() => setNoteTouched(true)}
        />
        <div className="flex justify-between gap-3 text-xs">
          <span
            role={noteTouched && noteProblem ? "alert" : undefined}
            className={noteTouched && noteProblem ? "text-status-danger" : "text-subtle-foreground"}
          >
            {noteTouched && noteProblem
              ? noteProblem
              : "Why you are changing the policy (5 to 500 characters). It appears in the version history."}
          </span>
          <span className="shrink-0 tabular-nums text-subtle-foreground">
            {note.trim().length} / {CHANGE_NOTE_MAX}
          </span>
        </div>
      </div>

      <ValidationResult
        result={validate.data}
        error={validate.error}
        domain={domain}
        notEnforcedCount={notEnforcedCount}
      />
      {saveError && !stale ? (
        <p role="alert" className="text-sm text-status-danger">
          {saveError.text}
        </p>
      ) : null}

      <div className="sticky -bottom-4 -mx-1 flex flex-wrap items-center justify-end gap-2 border-t border-border bg-background px-1 pt-3 pb-4">
        <div className="mr-auto">
          <ResetPolicyControl
            view={view}
            workspaceId={workspaceId}
            onRequest={(created) => {
              setRequest(created);
              notifyPending(created.requestId);
            }}
          />
        </div>
        <Button
          type="button"
          variant="ghost"
          onClick={reset}
          disabled={!dirty && !note && !allowLoosen}
        >
          Discard changes
        </Button>
        <Button
          type="button"
          variant="secondary"
          onClick={check}
          disabled={!dirty || hasProblem || validate.isPending}
        >
          {validate.isPending ? <Loader2 aria-hidden="true" className="animate-spin" /> : null}
          Check this change
        </Button>
        <Button type="submit" disabled={!dirty || hasProblem || save.isPending}>
          {save.isPending ? "Saving…" : loosens ? "Request approval" : "Save policy"}
        </Button>
      </div>
      <p className="sr-only" aria-live="polite">
        {loosens ? "This change loosens the policy and needs a second administrator." : ""}
      </p>
    </form>
  );
}
