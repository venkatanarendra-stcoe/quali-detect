import { zodResolver } from "@hookform/resolvers/zod";
import { AppPageLayout } from "@qmentisai/ui";
import { partitionPermissionKeys, roleKeyWarnings } from "@qmentisai/shared";
import { History, Lock, Pencil, RefreshCw, ShieldCheck, Trash2, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { Select } from "@/components/ui/select.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { Textarea } from "@/components/ui/textarea.jsx";
import {
  isPendingApproval,
  useNotifyPendingApproval,
} from "@/features/admin-changes/hooks/use-pending-approval.js";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { RoleCombinationNote } from "@/features/policies/index.js";
import { ROLE_CODES, ROLE_MESSAGES, WARNING_TEXT } from "../constants/index.js";
import { CloneRoleDialog } from "../components/clone-role-dialog.jsx";
import { DeleteRoleDialog } from "../components/delete-role-dialog.jsx";
import { ImpactPanel } from "../components/impact-panel.jsx";
import { PermissionPicker } from "../components/permission-picker.jsx";
import { RevisionsSheet } from "../components/revisions-sheet.jsx";
import { describeRoleError, keysOfRole, roleInUse } from "../components/role-bits.jsx";
import {
  useCreateRole,
  useImpact,
  useRole,
  useRolesList,
  useUpdateRole,
} from "../hooks/use-roles.js";
import { roleFormSchema } from "../schemas/role-schemas.js";

const sameKeys = (a, b) => a.length === b.length && a.every((k, i) => k === b[i]);

function Breadcrumb({ name }) {
  return (
    <nav aria-label="Breadcrumb" className="text-sm text-muted-foreground">
      <Link to="/roles" className="underline-offset-4 hover:underline">
        Roles
      </Link>
      <span aria-hidden="true"> / </span>
      <span aria-current="page">{name}</span>
    </nav>
  );
}

/** The sticky summary: counts by scope, the advisory warnings (the same function the server uses) and the actions. */
function SummaryCard({ keys, children }) {
  const { tenantKeys, workspaceKeys } = partitionPermissionKeys(keys);
  const warnings = roleKeyWarnings(keys);
  return (
    <aside
      aria-label="Summary"
      className="space-y-3 rounded-md border border-border bg-card p-4 lg:sticky lg:top-0 lg:self-start"
    >
      <p aria-live="polite" className="text-sm font-semibold">
        {keys.length} {keys.length === 1 ? "permission" : "permissions"} selected
        <span className="block text-xs font-normal text-muted-foreground">
          {tenantKeys.length} organization, {workspaceKeys.length} workspace
        </span>
      </p>
      {warnings.length > 0 ? (
        <ul className="space-y-2 text-sm">
          {warnings.map((w) => (
            <li key={w.kind} className="flex items-start gap-2 text-muted-foreground">
              <TriangleAlert
                aria-hidden="true"
                className="mt-0.5 size-4 shrink-0 text-status-warning"
              />
              <span>
                {WARNING_TEXT[w.kind]}{" "}
                <span className="font-mono text-[13px]">
                  {w.keys.slice(0, 4).join(", ")}
                  {w.keys.length > 4 ? ` and ${w.keys.length - 4} more` : ""}
                </span>
              </span>
            </li>
          ))}
        </ul>
      ) : null}
      {children}
    </aside>
  );
}

/** The editor and read view of one role (T-16 with T-54 and T-56), or the new-role form. */
function RoleEditor({ current: role, onReload }) {
  const navigate = useNavigate();
  const can = useCan();
  const notifyPending = useNotifyPendingApproval();
  const isNew = !role;
  const custom = isNew || role.kind === "custom";
  const mayManage = can("role.manage") && custom;
  const moduleOn = isNew || role.version !== undefined;
  const [editing, setEditing] = useState(isNew);
  const [keys, setKeys] = useState(() => (role ? keysOfRole(role) : []));
  const [basedOn, setBasedOn] = useState("");
  const [confirmedFor, setConfirmedFor] = useState("");
  const [previewFor, setPreviewFor] = useState("");
  const [pendingNote, setPendingNote] = useState(null);
  const [cloning, setCloning] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [history, setHistory] = useState(false);
  const roles = useRolesList({ enabled: isNew });
  const create = useCreateRole();
  const update = useUpdateRole();
  const impact = useImpact(role?.id);
  const form = useForm({
    resolver: zodResolver(roleFormSchema),
    values: { name: role?.name ?? "", description: role?.description ?? "" },
  });
  const errors = form.formState.errors;
  const original = useMemo(() => (role ? keysOfRole(role) : []), [role]);
  const keysChanged = !sameKeys(keys, original);
  const dirty = isNew || keysChanged || form.formState.isDirty;
  const inUse = roleInUse(role);
  const needsPreview = !isNew && moduleOn && inUse && keysChanged;
  const saveError = (isNew ? create.error : update.error) ?? null;
  const stale = saveError?.code === ROLE_CODES.conflict;
  const nameError =
    errors.name?.message ??
    (saveError &&
    (saveError.code === ROLE_CODES.nameTaken || saveError.code === ROLE_CODES.nameReserved)
      ? ROLE_MESSAGES.nameTaken
      : null);

  // a preview and its confirmation belong to the exact key set they were made for: any change of the keys makes them void
  const keysKey = keys.join("|");
  const previewing = previewFor === keysKey;
  const confirmed = confirmedFor === keysKey;
  const setConfirmed = (on) => setConfirmedFor(on ? keysKey : "");

  const startEdit = (next = original) => {
    setKeys(next);
    setEditing(true);
  };
  const cancel = () => {
    form.reset();
    setKeys(original);
    setEditing(false);
    setPreviewFor("");
    update.reset();
  };
  const preview = () => {
    setPreviewFor(keysKey);
    impact.mutate(keys);
  };

  const submit = form.handleSubmit(async (values) => {
    if (keys.length === 0) return;
    if (needsPreview && !previewing) {
      preview();
      return;
    }
    if (needsPreview && (!impact.data || !confirmed)) return;
    try {
      if (isNew) {
        const created = await create.mutateAsync({
          name: values.name,
          description: values.description,
          permissions: keys,
        });
        toast.success(`${created.name} created`);
        navigate(`/roles/${created.id}`, { replace: true });
        return;
      }
      const body = {
        roleId: role.id,
        ...(role.version !== undefined ? { expectedVersion: role.version } : {}),
        ...(values.name !== role.name ? { name: values.name } : {}),
        ...(values.description !== (role.description ?? "")
          ? { description: values.description }
          : {}),
        ...(keysChanged ? { permissions: keys } : {}),
      };
      const result = await update.mutateAsync(body);
      if (isPendingApproval(result)) {
        notifyPending(result.requestId);
        setPendingNote(result);
        cancel();
        return;
      }
      toast.success("Role saved", {
        description: "The change applies to everyone who holds it now.",
      });
      setEditing(false);
      setPreviewFor("");
    } catch {
      // the message is shown from the mutation state below
    }
  });

  const requiresApproval = Boolean(impact.data?.requiresApproval);
  const saveBlocked =
    keys.length === 0 ||
    (!isNew && !dirty) ||
    (needsPreview &&
      previewing &&
      (!impact.data || !confirmed || impact.data.notGrantableKeys.length > 0));
  const saveLabel = isNew
    ? "Create role"
    : needsPreview && !previewing
      ? "Review impact"
      : requiresApproval
        ? "Save and request approval"
        : "Save changes";

  const readOnly = !editing;
  return (
    <>
      {pendingNote ? (
        <div
          role="status"
          className="mb-4 flex items-start gap-2 rounded-md border border-border-strong p-3 text-sm"
        >
          <ShieldCheck aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          <span>
            Request created. A second administrator must approve it before anything changes.{" "}
            <Link
              className="text-primary-text underline-offset-4 hover:underline"
              to={`/admin-changes?request=${encodeURIComponent(pendingNote.requestId)}`}
            >
              View request
            </Link>
          </span>
        </div>
      ) : null}
      {role?.kind === "built_in" ? (
        <p className="mb-4 flex items-start gap-2 text-sm text-muted-foreground">
          <Lock aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
          <span>{ROLE_MESSAGES.builtIn}</span>
        </p>
      ) : null}
      <form onSubmit={submit} noValidate className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0 space-y-6">
          <section aria-label="Details" className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="role-name">Role name</Label>
                <Input
                  id="role-name"
                  autoComplete="off"
                  readOnly={readOnly}
                  aria-invalid={Boolean(nameError)}
                  aria-describedby={nameError ? "role-name-error" : "role-name-hint"}
                  {...form.register("name")}
                />
                {nameError ? (
                  <p id="role-name-error" className="text-xs text-status-danger">
                    {nameError}
                  </p>
                ) : (
                  <p id="role-name-hint" className="text-xs text-subtle-foreground">
                    3 to 64 characters. Names of the built-in roles are reserved.
                  </p>
                )}
              </div>
              {isNew ? (
                <div className="space-y-1.5">
                  <Label htmlFor="role-based-on">Based on</Label>
                  <Select
                    id="role-based-on"
                    value={basedOn}
                    onChange={(e) => {
                      const source = (roles.data?.items ?? []).find((r) => r.id === e.target.value);
                      setBasedOn(e.target.value);
                      if (source) setKeys(keysOfRole(source));
                    }}
                  >
                    <option value="">None, start empty</option>
                    {(roles.data?.items ?? []).map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name}
                      </option>
                    ))}
                  </Select>
                  {basedOn ? (
                    <p className="text-xs text-subtle-foreground">
                      Copied from {(roles.data?.items ?? []).find((r) => r.id === basedOn)?.name};
                      it will not stay linked.
                    </p>
                  ) : null}
                </div>
              ) : null}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="role-description">Description</Label>
              <Textarea
                id="role-description"
                rows={2}
                readOnly={readOnly}
                aria-invalid={Boolean(errors.description)}
                aria-describedby={errors.description ? "role-description-error" : undefined}
                {...form.register("description")}
              />
              {errors.description ? (
                <p id="role-description-error" className="text-xs text-status-danger">
                  {errors.description.message}
                </p>
              ) : null}
            </div>
          </section>
          <section aria-labelledby="role-permissions-title" className="space-y-2">
            <h2 id="role-permissions-title" className="text-base font-semibold">
              Permissions
            </h2>
            <PermissionPicker
              value={keys}
              onChange={setKeys}
              readOnly={readOnly}
              id="role-picker"
            />
          </section>
          {previewing ? (
            <ImpactPanel
              query={impact}
              confirmed={confirmed}
              onConfirmed={setConfirmed}
              inUse={inUse}
              onRetry={() => impact.mutate(keys)}
            />
          ) : null}
        </div>
        <SummaryCard keys={keys}>
          {stale ? (
            <div
              role="alert"
              className="space-y-2 rounded-sm border border-status-danger p-2 text-sm"
            >
              <p className="text-status-danger">{ROLE_MESSAGES.stale}</p>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => {
                  update.reset();
                  onReload?.();
                }}
              >
                <RefreshCw aria-hidden="true" />
                Reload
              </Button>
            </div>
          ) : saveError && !nameError ? (
            <p role="alert" className="text-sm text-status-danger">
              {describeRoleError(saveError)}
            </p>
          ) : null}
          {editing ? (
            <div className="flex flex-wrap gap-2">
              {moduleOn && !isNew ? (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={preview}
                  disabled={!keysChanged || keys.length === 0 || impact.isPending}
                >
                  Preview impact
                </Button>
              ) : null}
              <Button type="submit" disabled={saveBlocked || create.isPending || update.isPending}>
                {create.isPending || update.isPending ? "Saving…" : saveLabel}
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={isNew ? () => navigate("/roles") : cancel}
              >
                Cancel
              </Button>
              {keys.length === 0 ? (
                <p className="w-full text-xs text-muted-foreground">
                  Choose at least one permission.
                </p>
              ) : null}
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              {mayManage && moduleOn ? (
                <Button type="button" onClick={() => startEdit()}>
                  <Pencil aria-hidden="true" />
                  Edit
                </Button>
              ) : null}
              {can("role.manage") && moduleOn ? (
                <Button type="button" variant="secondary" onClick={() => setCloning(true)}>
                  Clone
                </Button>
              ) : null}
              {moduleOn && custom ? (
                <Button type="button" variant="secondary" onClick={() => setHistory(true)}>
                  <History aria-hidden="true" />
                  History
                </Button>
              ) : null}
              {mayManage && moduleOn ? (
                <Button type="button" variant="ghost" onClick={() => setDeleting(true)}>
                  <Trash2 aria-hidden="true" />
                  Delete
                </Button>
              ) : null}
            </div>
          )}
          {!isNew ? (
            <p className="text-xs text-muted-foreground">
              {role.assignmentCount ?? 0}{" "}
              {role.assignmentCount === 1 ? "assignment" : "assignments"}
              {role.memberCount !== undefined
                ? `, ${role.memberCount} ${role.memberCount === 1 ? "person" : "people"}`
                : ""}
              {role.version !== undefined ? `. Version ${role.version}.` : "."}
            </p>
          ) : null}
        </SummaryCard>
      </form>
      {role && cloning ? (
        <CloneRoleDialog role={role} open={cloning} onOpenChange={setCloning} />
      ) : null}
      {role && deleting ? (
        <DeleteRoleDialog
          role={role}
          open={deleting}
          onOpenChange={setDeleting}
          onDone={() => navigate("/roles", { replace: true })}
        />
      ) : null}
      {role && history ? (
        <RevisionsSheet
          roleId={role.id}
          open={history}
          onOpenChange={setHistory}
          onRestore={
            mayManage
              ? (permissions) => {
                  setHistory(false);
                  startEdit([...permissions].sort());
                  toast.message("Permissions loaded", {
                    description:
                      "Review them and save: they go through the same checks and preview.",
                  });
                }
              : undefined
          }
        />
      ) : null}
    </>
  );
}

/** T-16 route element for `/roles/new` and `/roles/:roleId`. */
export function RoleEditorPage() {
  const { roleId } = useParams();
  const can = useCan();
  const query = useRole(roleId);
  if (!roleId) {
    return (
      <AppPageLayout
        title="New role"
        description="A custom role is a set of permissions. You can only give permissions you hold yourself."
        breadcrumb={<Breadcrumb name="New role" />}
      >
        {can("role.manage") ? (
          <RoleEditor current={null} />
        ) : (
          <QueryErrorState error={{ status: 403, code: "FORBIDDEN", message: "Forbidden" }} />
        )}
      </AppPageLayout>
    );
  }
  const role = query.data;
  return (
    <AppPageLayout
      title={role ? role.name : "Role"}
      description={
        role ? (
          <span className="flex flex-wrap items-center gap-2">
            {role.kind === "built_in" ? (
              <Badge>
                <Lock aria-hidden="true" />
                Built-in
              </Badge>
            ) : (
              <Badge>Custom</Badge>
            )}
            <span>{role.description}</span>
          </span>
        ) : undefined
      }
      breadcrumb={<Breadcrumb name={role?.name ?? "Role"} />}
    >
      {query.isPending ? (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-9 w-72" />
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-64 w-full" />
          <span className="sr-only">Loading the role</span>
        </div>
      ) : null}
      {query.isError ? (
        <QueryErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : null}
      {role ? <RoleCombinationNote keys={keysOfRole(role)} /> : null}
      {role ? (
        <RoleEditor
          key={`${role.id}:${role.version ?? 0}`}
          current={role}
          onReload={() => query.refetch()}
        />
      ) : null}
    </AppPageLayout>
  );
}
