import { AppPageLayout } from "@qmentisai/ui";
import { Info, Lock, Plus, ShieldPlus } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { CloneRoleDialog } from "../components/clone-role-dialog.jsx";
import { DeleteRoleDialog } from "../components/delete-role-dialog.jsx";
import { ROLE_MESSAGES } from "../constants/index.js";
import { useRolesList } from "../hooks/use-roles.js";

const when = (iso) => new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" });

function RolesTable({ id, title, caption, rows, columns, empty }) {
  return (
    <section aria-labelledby={`${id}-title`} className="space-y-2">
      <h2 id={`${id}-title`} className="text-base font-semibold">
        {title}
      </h2>
      {rows.length === 0 ? (
        empty
      ) : (
        <div className="overflow-x-auto rounded-md border border-border">
          <table className="w-full min-w-[40rem] border-collapse text-left text-sm">
            <caption className="sr-only">{caption}</caption>
            <thead className="bg-card text-xs text-muted-foreground">
              <tr>
                {columns.map((c) => (
                  <th
                    key={c.id}
                    scope="col"
                    className={`px-3 py-2 font-medium ${c.className ?? ""}`}
                  >
                    {c.header}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((row) => (
                <tr key={row.id}>
                  {columns.map((c) => (
                    <td key={c.id} className={`px-3 py-2 align-top ${c.className ?? ""}`}>
                      {c.cell(row)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/**
 * T-15 Roles list: built-in roles (locked, View and Clone) and custom roles (View, Edit, Clone, Delete) with in-use counts. The tenant-wide
 * counts come from the role DTO. "Create custom role" and the row actions are absent without `role.manage`. When the custom-role module is
 * not turned on (the DTO carries no version) the list is read-only and says so.
 */
export function RolesPage() {
  const can = useCan();
  const canManage = can("role.manage");
  const query = useRolesList();
  const [q, setQ] = useState("");
  const [cloning, setCloning] = useState(null);
  const [deleting, setDeleting] = useState(null);
  const items = query.data?.items ?? [];
  const moduleOn = items.length === 0 || items.every((r) => r.version !== undefined);
  const needle = q.trim().toLowerCase();
  const visible = items.filter((r) => !needle || r.name.toLowerCase().includes(needle));
  const builtIn = visible.filter((r) => r.kind === "built_in");
  const custom = visible.filter((r) => r.kind === "custom");
  const actionable = canManage && moduleOn;

  const base = useMemo(
    () => [
      {
        id: "name",
        header: "Name",
        className: "min-w-40",
        cell: (r) => (
          <span className="flex flex-wrap items-center gap-2">
            <Link
              to={`/roles/${r.id}`}
              className="font-medium text-primary-text underline-offset-4 hover:underline"
            >
              {r.name}
            </Link>
            {r.kind === "built_in" ? (
              <Badge>
                <Lock aria-hidden="true" />
                Built-in
              </Badge>
            ) : null}
          </span>
        ),
      },
      {
        id: "description",
        header: "Description",
        className: "min-w-48 text-muted-foreground",
        cell: (r) => r.description,
      },
      {
        id: "permissions",
        header: "Permissions",
        className: "tabular-nums",
        cell: (r) => r.keyCount ?? r.tenantPermissions.length + r.workspacePermissions.length,
      },
      {
        id: "assignments",
        header: "Assignments",
        className: "tabular-nums",
        cell: (r) => (
          <span>
            {r.assignmentCount}
            {r.memberCount !== undefined ? (
              <span className="block text-xs text-muted-foreground">{r.memberCount} people</span>
            ) : null}
          </span>
        ),
      },
    ],
    [],
  );
  const actions = (r) => (
    <span className="flex flex-wrap justify-end gap-1.5">
      <Button asChild variant="ghost" size="sm">
        <Link to={`/roles/${r.id}`}>
          View<span className="sr-only"> {r.name}</span>
        </Link>
      </Button>
      {actionable ? (
        <Button variant="ghost" size="sm" onClick={() => setCloning(r)}>
          Clone<span className="sr-only"> {r.name}</span>
        </Button>
      ) : null}
      {actionable && r.kind === "custom" ? (
        <>
          <Button asChild variant="ghost" size="sm">
            <Link to={`/roles/${r.id}`}>
              Edit<span className="sr-only"> {r.name}</span>
            </Link>
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setDeleting(r)}>
            Delete<span className="sr-only"> {r.name}</span>
          </Button>
        </>
      ) : null}
    </span>
  );
  const actionColumn = {
    id: "actions",
    header: <span className="sr-only">Actions</span>,
    className: "text-right",
    cell: actions,
  };
  const customColumns = [
    ...base,
    {
      id: "updated",
      header: "Updated",
      className: "text-muted-foreground whitespace-nowrap",
      cell: (r) => when(r.updatedAt),
    },
    actionColumn,
  ];

  return (
    <AppPageLayout
      title="Roles and permissions"
      description="Roles are sets of permissions. Assign them to people or groups; edits apply to everyone who holds the role right away."
      actions={
        canManage ? (
          <Button asChild>
            <Link to="/roles/new">
              <Plus aria-hidden="true" />
              Create custom role
            </Link>
          </Button>
        ) : null
      }
    >
      {query.isPending ? (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-9 w-64" />
          <Skeleton className="h-40 w-full" />
          <Skeleton className="h-32 w-full" />
          <span className="sr-only">Loading roles</span>
        </div>
      ) : null}
      {query.isError ? (
        <QueryErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : null}
      {query.data ? (
        <div className="space-y-6">
          {!moduleOn ? (
            <p
              role="status"
              className="flex items-start gap-2 rounded-md border border-border-strong p-3 text-sm"
            >
              <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              <span>
                The custom role tools are not turned on for this organization. You can read the
                roles here.
              </span>
            </p>
          ) : null}
          <div className="w-full sm:w-64">
            <label htmlFor="roles-search" className="sr-only">
              Search roles
            </label>
            <Input
              id="roles-search"
              type="search"
              placeholder="Search roles"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              autoComplete="off"
            />
          </div>
          <RolesTable
            id="builtin"
            title="Built-in roles"
            caption="Built-in roles"
            rows={builtIn}
            columns={[...base, actionColumn]}
            empty={<p className="text-sm text-muted-foreground">No built-in role matches.</p>}
          />
          <RolesTable
            id="custom"
            title="Custom roles"
            caption="Custom roles"
            rows={custom}
            columns={customColumns}
            empty={
              needle ? (
                <p className="text-sm text-muted-foreground">No custom role matches.</p>
              ) : (
                <EmptyState
                  icon={ShieldPlus}
                  title="No custom roles yet"
                  description="Clone a built-in role to start."
                  actions={
                    canManage ? (
                      <Button asChild>
                        <Link to="/roles/new">Create custom role</Link>
                      </Button>
                    ) : null
                  }
                />
              )
            }
          />
          <p className="text-sm text-muted-foreground">{ROLE_MESSAGES.cloneNote}</p>
          {query.data.pagination && query.data.pagination.totalItems > items.length ? (
            <p className="text-sm text-muted-foreground">
              Showing the first {items.length} of {query.data.pagination.totalItems} roles. Search
              to find the others.
            </p>
          ) : null}
        </div>
      ) : null}
      {cloning ? (
        <CloneRoleDialog role={cloning} open onOpenChange={(open) => !open && setCloning(null)} />
      ) : null}
      {deleting ? (
        <DeleteRoleDialog
          role={deleting}
          open
          onOpenChange={(open) => !open && setDeleting(null)}
          onDone={() => setDeleting(null)}
        />
      ) : null}
    </AppPageLayout>
  );
}
