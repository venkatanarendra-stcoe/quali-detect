import { zodResolver } from "@hookform/resolvers/zod";
import { Lock } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/common/confirm-dialog.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { LoadingState } from "@/components/states/loading-state.jsx";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet.jsx";
import { Textarea } from "@/components/ui/textarea.jsx";
import { useSession } from "@/features/auth/hooks/use-session.js";
import { absoluteTime } from "@/features/executions/components/execution-bits.jsx";
import { FIELD_META } from "@/features/policies/constants/index.js";
import { NotEnforcedBadge } from "@/features/policies/components/policy-bits.jsx";
import { formatValue } from "@/features/policies/services/policy-mapper.js";
import { ADMIN_CHANGE_KINDS, MESSAGES } from "../constants/index.js";
import { describeRefusal } from "../constants/refusals.js";
import {
  useAdminChange,
  useApproveChange,
  useRejectChange,
  useWithdrawChange,
} from "../hooks/use-admin-changes.js";
import { rejectSchema } from "../schemas/admin-change-schemas.js";
import { AdminChangeStatus } from "./admin-change-status.jsx";

const HISTORY = {
  requested: "Requested",
  approved: "Approved",
  rejected: "Rejected",
  withdrawn: "Withdrawn",
  expired: "Expired",
  failed: "Failed",
  single_admin_waiver: "Single-administrator waiver",
};
const FAILURES = {
  revalidation_failed:
    "When it was approved, a safety rule no longer allowed the change, so nothing was changed.",
  requester_inactive: "The person who asked is no longer an active member, so nothing was changed.",
  requester_lacks_permission:
    "The person who asked no longer holds the permission this needs, so nothing was changed.",
  target_not_found: "The person, group or role it names no longer exists, so nothing was changed.",
  invalid_operation: "The request is no longer valid, so nothing was changed.",
  guard_refused:
    "A safety rule (for example keeping at least one administrator) refused it when it was approved, so nothing was changed.",
  conflict: "Something it depends on changed in the meantime, so nothing was changed.",
  operation_tampered: "The request no longer matches what was approved, so nothing was changed.",
};

function Row({ label, children }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 text-sm break-words">{children}</dd>
    </div>
  );
}

function Body({ request, onClose }) {
  const { me } = useSession();
  const approve = useApproveChange();
  const reject = useRejectChange();
  const withdraw = useWithdrawChange();
  const [confirmApprove, setConfirmApprove] = useState(false);
  const [rejecting, setRejecting] = useState(false);
  const form = useForm({ resolver: zodResolver(rejectSchema), defaultValues: { comment: "" } });
  const query = useAdminChange(request);

  if (query.isPending) return <LoadingState label="Loading request" rows={5} />;
  if (query.isError) return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  const c = query.data;
  const pending = c.status === "pending";
  const sod = c.cannotDecideReason === "separation_of_duties";
  const requesterIsMe = c.requestedBy?.id === me?.user?.id;
  const readOnly = pending && !c.canDecide && c.cannotDecideReason !== "separation_of_duties";
  const decideError = approve.error ?? reject.error ?? withdraw.error;
  const effect = c.summary.charAt(0).toLowerCase() + c.summary.slice(1);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <AdminChangeStatus status={c.status} />
        <Badge>{ADMIN_CHANGE_KINDS[c.kind] ?? c.kind}</Badge>
      </div>
      <p className="text-sm font-medium break-words" data-testid="change-operation">
        {c.operation?.description ?? c.summary}
      </p>
      {c.operation?.privilegedKeys?.length ? (
        <div>
          <p className="mb-1 flex items-center gap-1 text-xs text-muted-foreground">
            <Lock aria-hidden="true" className="size-3" />
            Privileged access involved
          </p>
          <ul className="flex flex-wrap gap-1.5">
            {c.operation.privilegedKeys.map((k) => (
              <li key={k}>
                <Badge className="font-mono">{k}</Badge>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {c.kind === "policy_relaxation" && c.operation?.change ? (
        <div className="space-y-1">
          <p className="text-xs text-muted-foreground">What changes (in effect now to after)</p>
          {c.operation.change.stale ? (
            <p role="alert" className="text-sm text-status-warning">
              The policy changed after this was requested, so approving it will be refused.
            </p>
          ) : null}
          <ul className="space-y-0.5 text-sm">
            {c.operation.change.changes.map((x) => (
              <li key={x.field}>
                <span className="font-medium">{FIELD_META[x.field]?.label ?? x.field}</span>{" "}
                {FIELD_META[x.field]?.notEnforcedFallback ? (
                  <>
                    <NotEnforcedBadge />{" "}
                  </>
                ) : null}
                <span className="text-muted-foreground tabular-nums">
                  {formatValue(FIELD_META[x.field], x.from)} to{" "}
                  {formatValue(FIELD_META[x.field], x.to)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Row label="Requested by">{c.requestedBy?.name ?? "—"}</Row>
        {c.kind === "policy_relaxation" ? null : (
          <Row label="Gives access to">{c.subject?.name ?? "—"}</Row>
        )}
        <Row label="Requested">{absoluteTime(c.requestedAt)}</Row>
        <Row label={c.status === "pending" ? "Expires" : "Expiry"}>{absoluteTime(c.expiresAt)}</Row>
        {c.decidedBy ? <Row label="Decided by">{c.decidedBy.name}</Row> : null}
        {c.decidedAt ? <Row label="Decided">{absoluteTime(c.decidedAt)}</Row> : null}
      </dl>
      {c.reason ? <Row label="Reason">{c.reason}</Row> : null}
      {c.decisionComment ? <Row label="Decision comment">{c.decisionComment}</Row> : null}
      {c.status === "failed" ? (
        <p
          role="alert"
          className="rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm"
        >
          {FAILURES[c.failureReason] ??
            "A safety rule refused the change when it was approved. Nothing was changed."}
        </p>
      ) : null}
      {c.status === "expired" ? (
        <p className="text-sm text-muted-foreground">Expired. It had no effect.</p>
      ) : null}

      {c.history?.length ? (
        <section aria-labelledby="history-title">
          <h3 id="history-title" className="mb-1.5 text-sm font-semibold">
            History
          </h3>
          <ol className="space-y-1.5 text-sm">
            {c.history.map((h, i) => (
              <li key={`${h.at}-${i}`} className="flex flex-wrap gap-x-2">
                <span className="font-medium">{HISTORY[h.action] ?? h.action}</span>
                <span className="text-muted-foreground">
                  {h.actor ? `by ${h.actor} · ` : ""}
                  {absoluteTime(h.at)}
                </span>
                {h.action === "single_admin_waiver" ? (
                  <span className="w-full text-muted-foreground">
                    No other administrator was available.
                  </span>
                ) : null}
                {h.note ? <span className="w-full text-muted-foreground">{h.note}</span> : null}
              </li>
            ))}
          </ol>
        </section>
      ) : null}

      {pending ? (
        <div className="space-y-3 border-t border-border pt-4">
          {sod ? (
            <p role="status" className="text-sm" data-testid="sod-message">
              {MESSAGES.sod}
            </p>
          ) : null}
          {readOnly ? (
            <p role="status" className="text-sm text-muted-foreground">
              You can see this request. Only another administrator can decide it.
            </p>
          ) : null}
          {rejecting && c.canDecide ? (
            <form
              noValidate
              className="space-y-2"
              onSubmit={form.handleSubmit((v) =>
                reject.mutate(
                  { id: c.id, comment: v.comment },
                  { onSuccess: () => (toast.success("Request rejected"), setRejecting(false)) },
                ),
              )}
            >
              <Label htmlFor="reject-comment">Comment (required)</Label>
              <Textarea
                id="reject-comment"
                rows={3}
                aria-invalid={Boolean(form.formState.errors.comment)}
                aria-describedby={
                  form.formState.errors.comment ? "reject-comment-error" : undefined
                }
                {...form.register("comment")}
              />
              {form.formState.errors.comment ? (
                <p id="reject-comment-error" className="text-xs text-status-danger">
                  {form.formState.errors.comment.message}
                </p>
              ) : null}
              <div className="flex gap-2">
                <Button type="submit" variant="destructive" disabled={reject.isPending}>
                  {reject.isPending ? "Rejecting…" : "Reject request"}
                </Button>
                <Button type="button" variant="ghost" onClick={() => setRejecting(false)}>
                  Cancel
                </Button>
              </div>
            </form>
          ) : (
            <div className="flex flex-wrap gap-2">
              {sod || c.canDecide ? (
                <>
                  <Button
                    disabled={!c.canDecide || approve.isPending}
                    aria-label={`Approve: ${effect}`}
                    onClick={() => setConfirmApprove(true)}
                  >
                    Approve
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={!c.canDecide || reject.isPending}
                    aria-label={`Reject: ${effect}`}
                    onClick={() => setRejecting(true)}
                  >
                    Reject
                  </Button>
                </>
              ) : null}
              {requesterIsMe ? (
                <Button
                  variant="ghost"
                  disabled={withdraw.isPending}
                  onClick={() =>
                    withdraw.mutate(c.id, { onSuccess: () => toast.success("Request withdrawn") })
                  }
                >
                  Withdraw request
                </Button>
              ) : null}
            </div>
          )}
          {decideError ? (
            <p role="alert" className="text-sm text-status-danger">
              {describeRefusal(decideError)}
            </p>
          ) : null}
        </div>
      ) : null}

      <ConfirmDialog
        open={confirmApprove}
        onOpenChange={(o) => {
          if (!o) {
            setConfirmApprove(false);
            approve.reset();
          }
        }}
        title="Approve this change?"
        description={`${c.summary}. Everything is checked again when you approve; if a safety rule no longer allows it, nothing changes.`}
        confirmLabel="Approve"
        pending={approve.isPending}
        error={approve.error}
        errorText={approve.error ? describeRefusal(approve.error) : undefined}
        onConfirm={() =>
          approve.mutate(
            { id: c.id, operationHash: c.operationHash },
            {
              onSuccess: (result) => {
                setConfirmApprove(false);
                if (result?.status === "failed") toast.error("The change could not be applied");
                else toast.success("Request approved");
              },
            },
          )
        }
      />
      <div className="sr-only" role="status" aria-live="polite">
        {c.status !== "pending" ? `Request ${c.status}` : ""}
      </div>
      <div className="flex justify-end">
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
    </div>
  );
}

/** T-59 detail of one admin-change request (a labelled sheet over the inbox; focus returns to the row on close). @param {{ requestId: string, onClose: () => void }} props */
export function AdminChangeSheet({ requestId, onClose }) {
  return (
    <Sheet open={Boolean(requestId)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent aria-describedby="change-desc">
        <SheetTitle className="text-lg font-semibold">Approval request</SheetTitle>
        <SheetDescription id="change-desc" className="text-sm text-muted-foreground">
          A change that needs a second administrator before it takes effect.
        </SheetDescription>
        {requestId ? <Body key={requestId} request={requestId} onClose={onClose} /> : null}
      </SheetContent>
    </Sheet>
  );
}
