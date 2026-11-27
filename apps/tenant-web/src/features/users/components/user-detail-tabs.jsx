import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/common/confirm-dialog.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { LoadingState } from "@/components/states/loading-state.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import { DisabledWithReason } from "@/features/authorization/components/permission-gate.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { useSession } from "@/features/auth/hooks/use-session.js";
import {
  useEffectivePermissions,
  useIaaRoles,
  useRevokeAssignment,
  useRevokeUserSessions,
  useUserAssignments,
} from "../hooks/use-users.js";
import { PasswordState, When } from "./bits.jsx";
import { AssignRoleSheet } from "./assign-role-sheet.jsx";

const scopeLabel = (a) =>
  a.scopeType === "tenant" ? "Organization" : (a.workspaceName ?? "A workspace");

/** T-10 Overview tab. */
export function OverviewTab({ user }) {
  return (
    <div className="space-y-4">
      <dl className="grid max-w-3xl grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
        <Field label="Joined">
          <When value={user.joinedAt} empty="Not yet" />
        </Field>
        <Field label="Last sign-in">
          <When value={user.lastLoginAt} />
        </Field>
        <Field label="Password">
          <PasswordState state={user.passwordState} />
        </Field>
        <Field label="Invitation">
          {user.invitation && user.invitation.status !== "none" ? (
            <span>
              {user.invitation.status === "pending"
                ? "Pending, expires "
                : user.invitation.status === "expired"
                  ? "Expired "
                  : "Revoked "}
              {user.invitation.status === "revoked" ? null : (
                <When value={user.invitation.expiresAt} />
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">None</span>
          )}
        </Field>
        <Field label="Groups">
          <span className="tabular-nums">{user.groupCount ?? 0}</span>
        </Field>
      </dl>
      <p className="max-w-3xl rounded-md border border-border bg-card px-3 py-2 text-sm text-muted-foreground">
        Group membership alone does not grant permissions; roles assigned to the group do.
      </p>
    </div>
  );
}

function Field({ label, children }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5">{children}</dd>
    </div>
  );
}

/**
 * T-10 Access tab: direct assignments (role-assignments API) and those that come through groups (effective permissions, read-only
 * here). Stepping down from one's OWN administrator role is allowed while another administrator remains; the API refuses the last one
 * with `LAST_TENANT_ADMIN` and the dialog shows that wording.
 */
export function AccessTab({ user }) {
  const can = useCan();
  const { me } = useSession();
  const direct = useUserAssignments(user.userId);
  const effective = useEffectivePermissions(user.userId, { enabled: true });
  const roles = useIaaRoles({ enabled: can("role.view") });
  const revoke = useRevokeAssignment();
  const [assigning, setAssigning] = useState(false);
  const [removing, setRemoving] = useState(null);
  const canAssign = can("role_assignment.manage_tenant");
  const self = me?.user?.id === user.userId;
  const assignReason = !canAssign
    ? "You do not have permission to assign roles."
    : !can("role.view")
      ? "Choosing a role needs permission to view roles."
      : user.status === "suspended"
        ? "Reactivate this person before assigning roles."
        : null;
  const viaGroups = (effective.data?.assignments ?? []).filter((a) => a.via === "group");
  const rows = [
    ...(direct.data ?? []).map((a) => ({
      key: a.id,
      id: a.id,
      role: a.role.name,
      scope: scopeLabel(a),
      via: "Direct",
      expiresAt: a.expiresAt,
      by: a.createdByName ?? (a.createdByUserId === me?.user?.id ? "You" : "An administrator"),
      at: a.createdAt,
      removable: true,
    })),
    ...viaGroups.map((a) => ({
      key: `g-${a.id}`,
      id: a.id,
      role: a.roleName,
      scope: a.scopeType === "tenant" ? "Organization" : "A workspace",
      via: "Through a group",
      expiresAt: a.expiresAt,
      by: null,
      at: null,
      removable: false,
    })),
  ];
  const adminRoleIds = new Set(
    (roles.data ?? [])
      .filter((r) => ["user.manage", "role.manage"].every((k) => r.tenantPermissions?.includes(k)))
      .map((r) => r.id),
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-base font-semibold">Role assignments</h2>
        <DisabledWithReason reason={assignReason}>
          <Button variant="secondary" onClick={() => setAssigning(true)}>
            Assign role
          </Button>
        </DisabledWithReason>
      </div>
      {direct.isPending ? (
        <LoadingState label="Loading assignments" rows={3} />
      ) : direct.isError ? (
        <QueryErrorState error={direct.error} onRetry={direct.refetch} />
      ) : rows.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="No access assigned"
          description="This person has no access until you assign a role."
        />
      ) : (
        <div className="overflow-x-auto rounded-md border border-border">
          <table className="w-full text-left text-sm">
            <caption className="sr-only">Role assignments of {user.name ?? user.email}</caption>
            <thead className="border-b border-border bg-secondary text-xs text-muted-foreground">
              <tr>
                {["Role", "Scope", "Assigned via", "Expires", "Assigned by", "Date"].map((h) => (
                  <th key={h} scope="col" className="px-3 py-2 font-medium whitespace-nowrap">
                    {h}
                  </th>
                ))}
                <th scope="col" className="px-3 py-2">
                  <span className="sr-only">Remove</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key} className="border-b border-border last:border-0">
                  <td className="px-3 py-2 font-medium">{r.role}</td>
                  <td className="px-3 py-2">{r.scope}</td>
                  <td className="px-3 py-2">{r.via}</td>
                  <td className="px-3 py-2">
                    <When value={r.expiresAt} />
                  </td>
                  <td className="px-3 py-2 text-muted-foreground">{r.by ?? "—"}</td>
                  <td className="px-3 py-2 text-muted-foreground">
                    {r.at ? <When value={r.at} /> : "—"}
                  </td>
                  <td className="px-3 py-2 text-right">
                    {r.removable ? (
                      <DisabledWithReason
                        reason={canAssign ? null : "You do not have permission to remove roles."}
                      >
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Remove ${r.role} from ${user.name ?? user.email}`}
                          onClick={() => setRemoving(r)}
                        >
                          Remove
                        </Button>
                      </DisabledWithReason>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <AssignRoleSheet
        open={assigning}
        onOpenChange={setAssigning}
        subjectType="user"
        subjectId={user.userId}
        subjectName={user.name ?? user.email}
      />
      <ConfirmDialog
        open={Boolean(removing)}
        onOpenChange={(open) => {
          if (!open) {
            setRemoving(null);
            revoke.reset();
          }
        }}
        title={`Remove ${removing?.role ?? "role"} from ${user.name ?? user.email}?`}
        description={
          self && removing && adminRoleIds.has(directRoleId(direct.data, removing.id))
            ? "You are about to step down from your own administrator access. This is allowed while another administrator remains; you lose the access immediately."
            : "They lose the access this role gave them. This is recorded in the audit log."
        }
        confirmLabel="Remove role"
        destructive
        pending={revoke.isPending}
        error={revoke.error}
        errorText={revoke.error ? describeRefusal(revoke.error, { context: "role" }) : undefined}
        onConfirm={() =>
          revoke.mutate(removing.id, {
            onSuccess: () => {
              toast.success("Role removed");
              setRemoving(null);
            },
          })
        }
      />
    </div>
  );
}
const directRoleId = (assignments, id) => assignments?.find((a) => a.id === id)?.role?.id;

/** T-10 Effective permissions tab: an audited read, fetched only when the tab is opened. */
export function EffectiveTab({ user }) {
  const query = useEffectivePermissions(user.userId);
  if (query.isPending) return <LoadingState label="Loading permissions" rows={4} />;
  if (query.isError) return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  const { permissions } = query.data;
  const blocks = [
    { id: "org", title: "Organization", keys: permissions.tenant },
    ...(permissions.workspaces ?? []).map((w) => ({
      id: w.id,
      title: w.name,
      keys: w.permissions,
    })),
  ];
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Viewing effective permissions is recorded in the audit log.
      </p>
      {blocks.map((b) => (
        <section key={b.id} aria-labelledby={`eff-${b.id}`}>
          <h3 id={`eff-${b.id}`} className="mb-1.5 text-sm font-semibold">
            {b.title}
          </h3>
          {b.keys.length === 0 ? (
            <p className="text-sm text-muted-foreground">No permissions.</p>
          ) : (
            <ul className="flex flex-wrap gap-1.5">
              {b.keys.map((k) => (
                <li key={k}>
                  <Badge className="font-mono">{k}</Badge>
                </li>
              ))}
            </ul>
          )}
        </section>
      ))}
    </div>
  );
}

/**
 * T-10 Sessions tab. One action, "End sessions in this organization": `POST /users/{id}/sessions/revoke` ends the person's sessions
 * whose active organization is THIS one and drops their live connections to it, nothing elsewhere (SPEC IAA-008, AS_BUILT_P1C.md). The
 * same mechanism runs automatically on suspend and remove (verified end to end by IAAC-01 and IAAC-02). The API enforces `user.manage`.
 */
export function SessionsTab({ user }) {
  const can = useCan();
  const { me } = useSession();
  const [open, setOpen] = useState(false);
  const revoke = useRevokeUserSessions();
  const name = user.name ?? user.email;
  const self = me?.user?.id === user.userId;
  const reason = can("user.manage") ? null : "You do not have permission to manage users.";
  const close = () => {
    setOpen(false);
    revoke.reset();
  };
  return (
    <div className="max-w-xl space-y-3 text-sm">
      <p>
        Sessions of {name} that use this organization end automatically when you suspend or remove
        them. Their sessions in other organizations are never affected.
      </p>
      <p className="text-muted-foreground">
        To end them now without changing their access, use the button below.
      </p>
      <DisabledWithReason reason={reason}>
        <Button variant="outline" onClick={() => setOpen(true)}>
          End sessions in this organization
        </Button>
      </DisabledWithReason>
      <ConfirmDialog
        open={open}
        onOpenChange={(next) => !next && close()}
        title={`End ${name}'s sessions in this organization?`}
        description={`${
          self
            ? "This includes your own session here: you will be signed out of this organization. "
            : ""
        }Their sessions that use this organization end and their live connections to it close. Their sessions in other organizations are not affected, and their access is unchanged: they can sign in again.`}
        confirmLabel="End sessions"
        destructive
        pending={revoke.isPending}
        error={revoke.error}
        errorText={revoke.error ? describeRefusal(revoke.error, { context: "user" }) : undefined}
        onConfirm={() =>
          revoke.mutate(user.userId, {
            onSuccess: (result) => {
              const n = result?.revoked ?? 0;
              toast.success(
                n === 0
                  ? "No sessions were active in this organization"
                  : `Ended ${n} ${n === 1 ? "session" : "sessions"} in this organization`,
              );
              close();
            },
          })
        }
      />
    </div>
  );
}
