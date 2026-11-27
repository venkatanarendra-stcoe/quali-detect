import { useRef, useState } from "react";
import { Lock } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button.jsx";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Select } from "@/components/ui/select.jsx";
import {
  isPendingApproval,
  useNotifyPendingApproval,
} from "@/features/admin-changes/hooks/use-pending-approval.js";
import { isApiError } from "@/lib/api/index.js";
import { ROLE_CODES } from "../constants/index.js";
import {
  useDeleteRole,
  useReassignAndDelete,
  useReassignPreview,
  useRolesList,
} from "../hooks/use-roles.js";
import { describeRefusal, describeRoleError } from "./role-bits.jsx";

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/** The counts the delete block reports: from the DTO, or from the 409 `details` when the role became used meanwhile. */
const usageOf = (role, details) => ({
  assignmentCount: details?.assignmentCount ?? role.assignmentCount ?? 0,
  userAssignmentCount: details?.userAssignmentCount ?? role.userAssignmentCount ?? 0,
  groupCount: details?.groupCount ?? role.groupCount ?? 0,
  workspaceAssignmentCount: details?.workspaceAssignmentCount ?? role.workspaceAssignmentCount ?? 0,
  memberCount: details?.memberCount ?? role.memberCount ?? 0,
});

/** The named people the reassignment affects (only a `role.manage` holder gets them): a scrollable list, at most 200, with the truncation notice. */
function AffectedMembers({ preview }) {
  if (preview.members.length === 0) return null;
  return (
    <div className="space-y-1.5">
      <p className="text-sm font-medium" id="affected-members-label">
        {plural(preview.total, "person is affected", "people are affected")}
      </p>
      <ul
        aria-labelledby="affected-members-label"
        data-testid="affected-members"
        className="max-h-48 divide-y divide-border overflow-y-auto rounded-sm border border-border text-sm"
      >
        {preview.members.map((m, i) => (
          <li
            key={`${m.userId}-${i}`}
            className="flex items-start justify-between gap-3 px-3 py-1.5"
          >
            <span className="min-w-0">
              <span className="block truncate font-medium" title={m.name ?? m.email}>
                {m.name ?? m.email}
              </span>
              <span className="block truncate text-xs text-muted-foreground">
                {m.name ? `${m.email}, ` : "Name appears after acceptance, "}
                {m.via === "group" ? `through ${m.groupName ?? "a group"}` : "directly"}
                {m.scope === "workspace" ? `, workspace ${m.workspaceName ?? ""}` : ""}
              </span>
            </span>
            {m.gainsPrivileged ? (
              <span title="Would gain privileged access" className="mt-0.5 inline-flex shrink-0">
                <Lock aria-hidden="true" className="size-3.5 text-muted-foreground" />
                <span className="sr-only">Would gain privileged access</span>
              </span>
            ) : null}
          </li>
        ))}
      </ul>
      {preview.truncated ? (
        <p className="text-xs text-muted-foreground" data-testid="affected-truncated">
          Showing {preview.members.length} of {preview.total}. The others are affected the same way.
        </p>
      ) : null}
    </div>
  );
}

/** What the action would do for the chosen replacement: the verdict first (refusal, approval), then the consequences. */
function PreviewPanel({ query }) {
  if (query.isPending)
    return (
      <p className="text-sm text-muted-foreground" aria-live="polite">
        Checking what would change…
      </p>
    );
  if (query.isError)
    return (
      <p role="alert" className="text-sm text-status-danger">
        {describeRoleError(query.error)}
      </p>
    );
  const d = query.data;
  return (
    <div className="space-y-3" aria-live="polite">
      {d.refusal ? (
        <p role="alert" className="text-sm text-status-danger" data-testid="reassign-refusal">
          {describeRefusal(d.refusal)}
        </p>
      ) : null}
      {d.outcome === "needs_approval" ? (
        <p className="text-sm" data-testid="reassign-needs-approval">
          This gives privileged access ({d.gainingPrivileged.keys.join(", ")}) to{" "}
          {plural(d.gainingPrivileged.users, "person", "people")}, so a second administrator must
          approve it. Nothing changes until then.
        </p>
      ) : null}
      {d.outcome === "ready" && d.singleAdministratorWaiver ? (
        <p className="text-sm">
          No other administrator can approve, so this goes ahead and is recorded.
        </p>
      ) : null}
      <p className="text-sm text-muted-foreground">
        {plural(d.moves.total, "assignment moves", "assignments move")}: {d.moves.tenant}{" "}
        organization-wide, {d.moves.workspace} in workspaces ({d.moves.user} direct, {d.moves.group}{" "}
        through groups).
      </p>
      <AffectedMembers preview={d} />
    </div>
  );
}

function DeleteBody({ role, onClose, onDone }) {
  const notifyPending = useNotifyPendingApproval();
  const cancelRef = useRef(null);
  const remove = useDeleteRole();
  const reassign = useReassignAndDelete();
  const roles = useRolesList();
  const [details, setDetails] = useState(null);
  const [replacementId, setReplacementId] = useState("");
  const [typed, setTyped] = useState("");
  const usage = usageOf(role, details);
  const inUse = usage.assignmentCount > 0;
  const typedOk = typed === role.name;
  const candidates = (roles.data?.items ?? []).filter((r) => r.id !== role.id);
  const replacement = candidates.find((r) => r.id === replacementId);
  const preview = useReassignPreview(role.id, replacementId, {
    enabled: inUse && Boolean(replacementId),
  });
  // the confirm button waits for the preview and stays off while the action would be refused
  const blocked =
    inUse && (!replacementId || !preview.isSuccess || preview.data.outcome === "refused");
  const error = remove.error ?? reassign.error;
  const pending = remove.isPending || reassign.isPending;

  async function submit(event) {
    event.preventDefault();
    if (!typedOk || pending) return;
    try {
      if (inUse) {
        const result = await reassign.mutateAsync({
          roleId: role.id,
          replacementRoleId: replacementId,
          expectedVersion: role.version,
        });
        if (isPendingApproval(result)) notifyPending(result.requestId);
        else
          toast.success(`${role.name} deleted`, {
            description: `${plural(result.moved + result.merged, "assignment moved", "assignments moved")} to ${replacement?.name ?? "the replacement"}.`,
          });
      } else {
        await remove.mutateAsync(role.id);
        toast.success(`${role.name} deleted`);
      }
      onDone();
    } catch (caught) {
      // the role became used between the list and the click: show the counts and offer the reassign path
      if (isApiError(caught) && caught.code === ROLE_CODES.inUse) setDetails(caught.details ?? {});
    }
  }

  return (
    <DialogContent
      onOpenAutoFocus={(event) => {
        // a destructive dialog opens on Cancel
        event.preventDefault();
        cancelRef.current?.focus();
      }}
    >
      <form onSubmit={submit}>
        <DialogHeader>
          <DialogTitle>
            {inUse ? `Reassign and delete ${role.name}` : `Delete ${role.name}?`}
          </DialogTitle>
          <DialogDescription>
            {inUse
              ? "This role is still assigned. Choose the role that takes over its assignments, then it is deleted."
              : "This cannot be undone. The history of the role stays in the audit log."}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          {inUse ? (
            <>
              <ul className="space-y-0.5 text-sm" aria-label="Where this role is used">
                <li>
                  {plural(
                    usage.userAssignmentCount,
                    "person is assigned directly",
                    "people are assigned directly",
                  )}
                </li>
                <li>{plural(usage.groupCount, "group holds it", "groups hold it")}</li>
                {usage.workspaceAssignmentCount > 0 ? (
                  <li>
                    {plural(
                      usage.workspaceAssignmentCount,
                      "assignment is in a workspace",
                      "assignments are in workspaces",
                    )}
                  </li>
                ) : null}
                <li className="text-muted-foreground">
                  {plural(usage.memberCount, "person has", "people have")} access through it now.
                </li>
              </ul>
              <div className="space-y-1.5">
                <Label htmlFor="replacement-role">Role that takes over</Label>
                <Select
                  id="replacement-role"
                  value={replacementId}
                  onChange={(e) => setReplacementId(e.target.value)}
                >
                  <option value="">None, I will revoke the assignments first</option>
                  {candidates.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.name} ({r.kind === "built_in" ? "built-in" : "custom"})
                    </option>
                  ))}
                </Select>
                {roles.isError ? (
                  <p role="alert" className="text-sm text-status-danger">
                    The roles could not be loaded. Close this dialog and try again.
                  </p>
                ) : null}
              </div>
              {replacement ? (
                <p className="rounded-sm border border-border p-3 text-sm" aria-live="polite">
                  {plural(usage.assignmentCount, "assignment moves", "assignments move")} to{" "}
                  <span className="font-medium">{replacement.name}</span>. People get its{" "}
                  {replacement.keyCount ?? "own"} permissions and lose the permissions only this
                  role gave them. The change applies immediately. If the replacement gives
                  privileged access, a second administrator must approve.
                </p>
              ) : (
                <p className="text-sm text-muted-foreground">
                  Choose a role to continue, or revoke the assignments first.
                </p>
              )}
              {replacement ? <PreviewPanel query={preview} /> : null}
            </>
          ) : null}
          <div className="space-y-1.5">
            <Label htmlFor="delete-typed">
              Type <span className="font-mono font-semibold">{role.name}</span> to confirm
            </Label>
            <Input
              id="delete-typed"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          {error ? (
            <p role="alert" className="text-sm text-status-danger">
              {isApiError(error) && error.code === ROLE_CODES.inUse
                ? "This role is still assigned. Choose the role that takes over, or revoke the assignments first."
                : describeRoleError(error)}
            </p>
          ) : null}
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" onClick={onClose} ref={cancelRef}>
            Cancel
          </Button>
          <Button type="submit" variant="destructive" disabled={!typedOk || pending || blocked}>
            {pending ? "Working…" : inUse ? "Reassign and delete" : "Delete role"}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

/**
 * T-55: delete an unused role (typed name), or reassign-and-delete a role in use: the counts, the replacement, the consequence and the typed
 * confirmation. Refusals (last administrator, escalation, a stale version) are worded as in SCREENS section 5; a privileged replacement is
 * filed for a second administrator (202). @param {{ role: any, open: boolean, onOpenChange: (open: boolean) => void, onDone: () => void }} props
 */
export function DeleteRoleDialog({ role, open, onOpenChange, onDone }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && role ? (
        <DeleteBody
          role={role}
          onClose={() => onOpenChange(false)}
          onDone={() => {
            onOpenChange(false);
            onDone?.();
          }}
        />
      ) : null}
    </Dialog>
  );
}
