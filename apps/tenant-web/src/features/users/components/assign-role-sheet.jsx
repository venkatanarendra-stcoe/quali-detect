import { zodResolver } from "@hookform/resolvers/zod";
import { Lock } from "lucide-react";
import { useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { toast } from "sonner";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Select } from "@/components/ui/select.jsx";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet.jsx";
import { MESSAGES, isPrivilegedRole } from "@/features/admin-changes/constants/index.js";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import {
  isPendingApproval,
  useNotifyPendingApproval,
} from "@/features/admin-changes/hooks/use-pending-approval.js";
import { usePermissions } from "@/features/authorization/hooks/use-permissions.js";
import { useAccessPolicyLimits, useCreateAssignment, useIaaRoles } from "../hooks/use-users.js";
import {
  expiryHelp,
  expiryProblem,
  maxExpiryDate,
  privilegedState,
} from "../schemas/privileged-expiry.js";
import { assignRoleSchema } from "../schemas/user-schemas.js";

/** Whether the viewer holds every key of the role (usability only; the API's escalation guard decides). */
function useCanGrant() {
  const permissions = usePermissions();
  const tenant = new Set(permissions.tenant ?? []);
  const all = new Set(permissions.allWorkspaces ?? []);
  return (role) =>
    (role.tenantPermissions ?? []).every((k) => tenant.has(k)) &&
    (role.workspacePermissions ?? []).every((k) => all.has(k));
}

/**
 * T-10 "Assign role" side sheet, also used for a group (T-12). Roles the viewer may not grant are listed disabled ("You cannot grant
 * this role"). A role holding privileged access shows the notice and the button reads "Request approval"; when the API answers 202 the
 * request toast links to the inbox. Scope is the whole organization here; workspace roles are assigned from the workspace.
 * @param {{ open: boolean, onOpenChange: (open: boolean) => void, subjectType: "user" | "group", subjectId: string, subjectName: string }} props
 */
export function AssignRoleSheet({ open, onOpenChange, subjectType, subjectId, subjectName }) {
  const roles = useIaaRoles({ enabled: open });
  const canGrant = useCanGrant();
  const create = useCreateAssignment();
  const [tomorrow] = useState(() => new Date(Date.now() + 86_400_000).toISOString().slice(0, 10));
  const notify = useNotifyPendingApproval();
  const form = useForm({
    resolver: zodResolver(assignRoleSchema),
    defaultValues: { roleId: "", expiresAt: "" },
  });
  const roleId = useWatch({ control: form.control, name: "roleId" });
  const chosen = (roles.data ?? []).find((r) => r.id === roleId);
  const privileged = chosen ? isPrivilegedRole(chosen) : false;
  // the Access policy limit on privileged assignments (usability only; the API answers 409 POLICY_VIOLATION)
  const limit = useAccessPolicyLimits({ enabled: open }).privilegedAssignmentMaxDays;
  const state = chosen ? privilegedState(chosen) : "no";
  const limited = Boolean(limit) && state !== "no";
  const expiryRequired = limited && state === "yes";

  const close = () => {
    create.reset();
    form.reset();
    onOpenChange(false);
  };
  const submit = form.handleSubmit((values) => {
    if (limited && (expiryRequired || values.expiresAt)) {
      const problem = expiryProblem(values.expiresAt, limit);
      if (problem) {
        form.setError("expiresAt", { type: "policy", message: problem });
        return;
      }
    }
    create.mutate(
      {
        subjectType,
        subjectId,
        roleId: values.roleId,
        ...(values.expiresAt ? { expiresAt: new Date(values.expiresAt).toISOString() } : {}),
      },
      {
        onSuccess: (result) => {
          if (isPendingApproval(result)) notify(result.requestId);
          else toast.success(`${chosen?.name ?? "Role"} assigned to ${subjectName}`);
          close();
        },
      },
    );
  });
  const errors = form.formState.errors;

  return (
    <Sheet open={open} onOpenChange={(next) => !next && close()}>
      <SheetContent aria-describedby="assign-role-desc">
        <SheetTitle className="text-lg font-semibold">Assign role to {subjectName}</SheetTitle>
        <SheetDescription id="assign-role-desc" className="text-sm text-muted-foreground">
          The role decides what {subjectType === "group" ? "every member of the group" : "they"} can
          do across the whole organization. Group membership alone grants nothing.
        </SheetDescription>
        <form onSubmit={submit} noValidate className="flex flex-1 flex-col gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="assign-role">Role</Label>
            <Controller
              control={form.control}
              name="roleId"
              render={({ field }) => (
                <Select
                  id="assign-role"
                  value={field.value}
                  onChange={(e) => field.onChange(e.target.value)}
                  onBlur={field.onBlur}
                  aria-invalid={Boolean(errors.roleId)}
                  aria-describedby={errors.roleId ? "assign-role-error" : undefined}
                  placeholder={roles.isPending ? "Loading roles…" : "Choose a role"}
                >
                  <option value="">Choose a role</option>
                  {(roles.data ?? []).map((r) => (
                    <option key={r.id} value={r.id} disabled={!canGrant(r)}>
                      {r.name}
                      {canGrant(r) ? "" : " (You cannot grant this role)"}
                    </option>
                  ))}
                </Select>
              )}
            />
            {errors.roleId ? (
              <p id="assign-role-error" className="text-xs text-status-danger">
                {errors.roleId.message}
              </p>
            ) : null}
            {roles.isError ? (
              <p role="alert" className="text-xs text-status-danger">
                Could not load roles. Close this panel and try again.
              </p>
            ) : null}
          </div>
          {privileged ? (
            <p
              className="flex items-start gap-2 rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm"
              data-testid="privileged-notice"
            >
              <Lock aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-status-warning" />
              <span>{MESSAGES.privilegedRole}</span>
            </p>
          ) : null}
          <div className="space-y-1.5">
            <Label htmlFor="assign-expiry">
              {expiryRequired ? "Expires (required)" : "Expires (optional)"}
            </Label>
            <Input
              id="assign-expiry"
              type="date"
              min={tomorrow}
              max={limited ? maxExpiryDate(limit) : undefined}
              aria-describedby={
                [
                  limited ? "assign-expiry-help" : null,
                  errors.expiresAt ? "assign-expiry-error" : null,
                ]
                  .filter(Boolean)
                  .join(" ") || undefined
              }
              aria-invalid={Boolean(errors.expiresAt)}
              {...form.register("expiresAt")}
            />
            {limited ? (
              <p id="assign-expiry-help" className="text-xs text-muted-foreground">
                {expiryHelp(limit, state)}
              </p>
            ) : null}
            {errors.expiresAt ? (
              <p id="assign-expiry-error" className="text-xs text-status-danger">
                {errors.expiresAt.message}
              </p>
            ) : null}
          </div>
          {create.error ? (
            <p role="alert" className="text-sm text-status-danger">
              {describeRefusal(create.error, { context: "user" })}
            </p>
          ) : null}
          <div className="mt-auto flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={create.isPending}>
              {create.isPending ? "Working…" : privileged ? "Request approval" : "Assign role"}
            </Button>
          </div>
        </form>
      </SheetContent>
    </Sheet>
  );
}
