import { AppPageLayout } from "@qmentisai/ui";
import { ArrowLeft, MoreHorizontal, Plus, UsersRound } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/common/confirm-dialog.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { LoadingState } from "@/components/states/loading-state.jsx";
import { Button } from "@/components/ui/button.jsx";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu.jsx";
import { Input } from "@/components/ui/input.jsx";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import { DisabledWithReason } from "@/features/authorization/components/permission-gate.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { AssignRoleSheet } from "@/features/users/components/assign-role-sheet.jsx";
import { When } from "@/features/users/components/bits.jsx";
import { UsersGroupsTabs } from "@/features/users/components/users-groups-tabs.jsx";
import { useDebouncedValue } from "@/hooks/use-debounced-value.js";
import { cn } from "@/lib/cn.js";
import { AddMemberSheet, GroupFormDialog } from "../components/group-dialogs.jsx";
import {
  useDeleteGroup,
  useGroup,
  useGroupAssignments,
  useGroupMembers,
  useGroupsList,
  useRemoveMember,
  useRevokeGroupRole,
} from "../hooks/use-groups.js";

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function GroupList({ activeId }) {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");
  const debounced = useDebouncedValue(search, 300);
  useEffect(() => {
    setParams(
      (cur) => {
        const next = new URLSearchParams(cur);
        if (debounced) next.set("q", debounced);
        else next.delete("q");
        return next;
      },
      { replace: true },
    );
  }, [debounced, setParams]);
  const list = useGroupsList({ q: debounced || undefined, pageSize: 100, sort: "name:asc" });
  const keep = debounced ? `?q=${encodeURIComponent(debounced)}` : "";
  return (
    <section aria-label="Groups" className="min-w-0">
      <label htmlFor="groups-search" className="sr-only">
        Search groups
      </label>
      <Input
        id="groups-search"
        type="search"
        placeholder="Search groups"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        autoComplete="off"
        className="mb-3"
      />
      {list.isPending ? (
        <LoadingState label="Loading groups" rows={4} />
      ) : list.isError ? (
        <QueryErrorState error={list.error} onRetry={list.refetch} />
      ) : list.data.items.length === 0 ? (
        <EmptyState
          icon={UsersRound}
          title={debounced ? "No groups match" : "No groups yet"}
          description={
            debounced
              ? "Try a different search."
              : "Create a group to give several people the same roles."
          }
        />
      ) : (
        <ul className="divide-y divide-border rounded-md border border-border">
          {list.data.items.map((g) => (
            <li key={g.id}>
              <Link
                to={`/groups/${g.id}${keep}`}
                aria-current={g.id === activeId ? "page" : undefined}
                className={cn(
                  "flex flex-col gap-0.5 px-3 py-2 text-sm outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset",
                  g.id === activeId && "bg-secondary",
                )}
              >
                <span className="truncate font-medium" title={g.name}>
                  {g.name}
                </span>
                <span className="text-xs text-muted-foreground">
                  {plural(g.memberCount, "member", "members")} ·{" "}
                  {plural(g.assignmentCount ?? 0, "role assignment", "role assignments")}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function GroupDetail({ groupId }) {
  const can = useCan();
  const navigate = useNavigate();
  const group = useGroup(groupId);
  const members = useGroupMembers(groupId);
  const assignments = useGroupAssignments(groupId, { enabled: can("role.view") });
  const removeMember = useRemoveMember();
  const revokeRole = useRevokeGroupRole();
  const deleteGroup = useDeleteGroup();
  const [dialog, setDialog] = useState(null); // edit | delete | add | assign | { remove: member } | { revoke: assignment }
  const manage = can("group.manage");
  const assign = can("role_assignment.manage_tenant");
  const close = () => {
    setDialog(null);
    removeMember.reset();
    revokeRole.reset();
    deleteGroup.reset();
  };

  if (group.isPending) return <LoadingState label="Loading group" rows={5} />;
  if (group.isError) return <QueryErrorState error={group.error} onRetry={group.refetch} />;
  const g = group.data;
  const memberItems = members.data?.items ?? [];
  const assignmentItems = assignments.data?.items ?? [];
  const manageReason = manage ? null : "You do not have permission to manage groups.";
  const assignReason = !assign
    ? "You do not have permission to assign roles."
    : !can("role.view")
      ? "Choosing a role needs permission to view roles."
      : null;

  return (
    <section aria-labelledby="group-title" className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 id="group-title" className="text-lg leading-7 font-semibold break-words">
            {g.name}
          </h2>
          {g.description ? (
            <p className="mt-0.5 text-sm text-muted-foreground break-words">{g.description}</p>
          ) : null}
        </div>
        {manage ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" aria-label={`Actions for group ${g.name}`}>
                <MoreHorizontal aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem onSelect={() => setDialog("edit")}>Rename or edit</DropdownMenuItem>
              <DropdownMenuItem className="text-status-danger" onSelect={() => setDialog("delete")}>
                Delete group
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null}
      </div>
      <p className="rounded-md border border-border bg-card px-3 py-2 text-sm text-muted-foreground">
        Members receive every role assigned to this group.
      </p>

      <section aria-labelledby="members-title" className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h3 id="members-title" className="text-base font-semibold">
            Members{members.data ? ` (${memberItems.length})` : ""}
          </h3>
          <DisabledWithReason reason={manageReason}>
            <Button variant="secondary" onClick={() => setDialog("add")}>
              Add member
            </Button>
          </DisabledWithReason>
        </div>
        {members.isPending ? (
          <LoadingState label="Loading members" rows={3} />
        ) : members.isError ? (
          <QueryErrorState error={members.error} onRetry={members.refetch} />
        ) : memberItems.length === 0 ? (
          <EmptyState
            icon={UsersRound}
            title="No members"
            description="Add people to give them this group's roles."
          />
        ) : (
          <div className="overflow-x-auto rounded-md border border-border">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Members of {g.name}</caption>
              <thead className="border-b border-border bg-secondary text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Name
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Email
                  </th>
                  <th scope="col" className="px-3 py-2">
                    <span className="sr-only">Remove</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {memberItems.map((m) => (
                  <tr key={m.userId} className="border-b border-border last:border-0">
                    <td className="px-3 py-2 font-medium">
                      <Link to={`/users/${m.userId}`} className="hover:underline">
                        {m.name ?? m.email}
                      </Link>
                    </td>
                    <td className="px-3 py-2 text-muted-foreground">{m.email}</td>
                    <td className="px-3 py-2 text-right">
                      <DisabledWithReason reason={manageReason}>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Remove ${m.name ?? m.email} from ${g.name}`}
                          onClick={() => setDialog({ remove: m })}
                        >
                          Remove
                        </Button>
                      </DisabledWithReason>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section aria-labelledby="roles-title" className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h3 id="roles-title" className="text-base font-semibold">
            Role assignments
          </h3>
          <DisabledWithReason reason={assignReason}>
            <Button variant="secondary" onClick={() => setDialog("assign")}>
              Assign role to group
            </Button>
          </DisabledWithReason>
        </div>
        {!can("role.view") ? (
          <EmptyState
            title="Role assignments are hidden"
            description="Seeing the roles of a group needs permission to view roles."
          />
        ) : assignments.isPending ? (
          <LoadingState label="Loading assignments" rows={3} />
        ) : assignments.isError ? (
          <QueryErrorState error={assignments.error} onRetry={assignments.refetch} />
        ) : assignmentItems.length === 0 ? (
          <EmptyState
            title="No roles assigned"
            description="Until a role is assigned, members of this group gain nothing from it."
          />
        ) : (
          <div className="overflow-x-auto rounded-md border border-border">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Role assignments of {g.name}</caption>
              <thead className="border-b border-border bg-secondary text-xs text-muted-foreground">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Role
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Scope
                  </th>
                  <th scope="col" className="px-3 py-2 font-medium">
                    Expires
                  </th>
                  <th scope="col" className="px-3 py-2">
                    <span className="sr-only">Revoke</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {assignmentItems.map((a) => (
                  <tr key={a.id} className="border-b border-border last:border-0">
                    <td className="px-3 py-2 font-medium">{a.role.name}</td>
                    <td className="px-3 py-2">
                      {a.scopeType === "tenant"
                        ? "Organization"
                        : (a.workspaceName ?? "A workspace")}
                    </td>
                    <td className="px-3 py-2">
                      <When value={a.expiresAt} />
                    </td>
                    <td className="px-3 py-2 text-right">
                      <DisabledWithReason
                        reason={assign ? null : "You do not have permission to remove roles."}
                      >
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Revoke ${a.role.name} from ${g.name}`}
                          onClick={() => setDialog({ revoke: a })}
                        >
                          Revoke
                        </Button>
                      </DisabledWithReason>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <GroupFormDialog open={dialog === "edit"} onOpenChange={(o) => !o && close()} group={g} />
      <AddMemberSheet
        open={dialog === "add"}
        onOpenChange={(o) => !o && close()}
        group={g}
        assignments={assignmentItems}
        memberIds={memberItems.map((m) => m.userId)}
      />
      <AssignRoleSheet
        open={dialog === "assign"}
        onOpenChange={(o) => !o && close()}
        subjectType="group"
        subjectId={g.id}
        subjectName={g.name}
      />
      <ConfirmDialog
        open={Boolean(dialog?.remove)}
        onOpenChange={(o) => !o && close()}
        title={`Remove ${dialog?.remove?.name ?? "member"} from ${g.name}?`}
        description="They lose the roles this group gave them. Roles assigned to them directly are not affected."
        confirmLabel="Remove member"
        destructive
        pending={removeMember.isPending}
        error={removeMember.error}
        errorText={
          removeMember.error ? describeRefusal(removeMember.error, { context: "group" }) : undefined
        }
        onConfirm={() =>
          removeMember.mutate(
            { groupId: g.id, userId: dialog.remove.userId },
            { onSuccess: () => (toast.success("Member removed"), close()) },
          )
        }
      />
      <ConfirmDialog
        open={Boolean(dialog?.revoke)}
        onOpenChange={(o) => !o && close()}
        title={`Revoke ${dialog?.revoke?.role?.name ?? "role"} from ${g.name}?`}
        description="Every member of the group loses the access this role gave them."
        confirmLabel="Revoke role"
        destructive
        pending={revokeRole.isPending}
        error={revokeRole.error}
        errorText={
          revokeRole.error ? describeRefusal(revokeRole.error, { context: "group" }) : undefined
        }
        onConfirm={() =>
          revokeRole.mutate(dialog.revoke.id, {
            onSuccess: () => (toast.success("Role revoked"), close()),
          })
        }
      />
      <ConfirmDialog
        open={dialog === "delete"}
        onOpenChange={(o) => !o && close()}
        title={`Delete ${g.name}?`}
        description="The group and its role assignments are removed. Members lose the roles it gave them. This cannot be undone."
        confirmLabel="Delete group"
        confirmText={g.name}
        destructive
        pending={deleteGroup.isPending}
        error={deleteGroup.error}
        errorText={
          deleteGroup.error ? describeRefusal(deleteGroup.error, { context: "group" }) : undefined
        }
        onConfirm={() =>
          deleteGroup.mutate(g.id, {
            onSuccess: () => {
              toast.success("Group deleted");
              close();
              navigate("/groups");
            },
          })
        }
      />
    </section>
  );
}

/**
 * T-12 Groups: a list on the left and the selected group on the right; below 1024 px it is list-then-detail with a back link.
 * `/groups` and `/groups/:groupId` render this page. Create, rename and delete live in the menus; delete needs the group's name typed.
 */
export function GroupsPage() {
  const { groupId } = useParams();
  const can = useCan();
  const [creating, setCreating] = useState(false);
  const navigate = useNavigate();
  return (
    <AppPageLayout
      title="Groups"
      description="Groups give several people the same roles. Group membership alone grants nothing."
      actions={
        can("group.manage") ? (
          <Button onClick={() => setCreating(true)}>
            <Plus aria-hidden="true" />
            New group
          </Button>
        ) : null
      }
    >
      <UsersGroupsTabs />
      <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
        <div className={cn(groupId && "hidden lg:block")}>
          <GroupList activeId={groupId} />
        </div>
        <div className={cn(!groupId && "hidden lg:block")}>
          {groupId ? (
            <>
              <Link
                to="/groups"
                className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:underline lg:hidden"
              >
                <ArrowLeft aria-hidden="true" className="size-4" />
                All groups
              </Link>
              <GroupDetail key={groupId} groupId={groupId} />
            </>
          ) : (
            <EmptyState
              icon={UsersRound}
              title="Select a group"
              description="Choose a group to see its members and roles."
            />
          )}
        </div>
      </div>
      <GroupFormDialog
        open={creating}
        onOpenChange={setCreating}
        onSaved={(saved) => saved?.id && navigate(`/groups/${saved.id}`)}
      />
    </AppPageLayout>
  );
}
