import { AppPageLayout } from "@qmentisai/ui";
import { ClipboardCheck, UserPlus, Users } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { QueryTable } from "@/components/common/query-table.jsx";
import { StatusChip } from "@/components/common/status-chip.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Select } from "@/components/ui/select.jsx";
import { ADMIN_CHANGE_APPROVE } from "@/features/admin-changes/constants/index.js";
import { useHoldsTenantKey } from "@/features/admin-changes/hooks/use-holds-key.js";
import { usePendingCount } from "@/features/admin-changes/hooks/use-admin-changes.js";
import { useSession, useTenantId } from "@/features/auth/hooks/use-session.js";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { useGroupsList } from "@/features/groups/hooks/use-groups.js";
import { useDebouncedValue } from "@/hooks/use-debounced-value.js";
import { useListParams, usePageList } from "@/hooks/use-page-list.js";
import { AccessSummaryStrip } from "../components/access-summary-strip.jsx";
import {
  InviteBadge,
  PasswordState,
  PersonCell,
  PrivilegedMark,
  RoleChips,
  When,
} from "../components/bits.jsx";
import { InviteUserDialog } from "../components/invite-user-dialog.jsx";
import { UserActions } from "../components/user-actions.jsx";
import { UsersGroupsTabs } from "../components/users-groups-tabs.jsx";
import { useAccessSummary, useIaaRoles, iaaKeys } from "../hooks/use-users.js";
import { readUserFilters } from "../schemas/user-schemas.js";
import { usersService } from "../services/users-service.js";

/**
 * T-09 Users list and access summary. Filters, sort and page live in the URL. "Invite user" is the page's one primary action and is
 * absent without `user.manage`. The summary is advisory and degrades on its own. No bulk actions (a bulk privileged change would
 * bypass the per-item guards).
 */
export function UsersPage() {
  const can = useCan();
  const navigate = useNavigate();
  const tenantId = useTenantId();
  const { me } = useSession();
  const { searchParams, update, page, pageSize, setPage, setPageSize, reset } = useListParams();
  const filters = readUserFilters(searchParams);
  const [inviting, setInviting] = useState(
    searchParams.get("invite") === "1" && can("user.manage"),
  );
  const [search, setSearch] = useState(filters.q);
  const debounced = useDebouncedValue(search, 300);
  const canManage = can("user.manage");
  const canViewRoles = can("role.view");
  const canViewGroups = can("group.view");
  const isApprover = useHoldsTenantKey(ADMIN_CHANGE_APPROVE);

  useEffect(() => {
    if (debounced !== filters.q) update({ q: debounced });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only the debounced text drives the URL
  }, [debounced]);
  useEffect(() => {
    if (searchParams.get("invite")) update({ invite: "" }, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one-time cleanup of the deep link
  }, []);

  const summary = useAccessSummary();
  const roles = useIaaRoles({ enabled: canViewRoles });
  const groups = useGroupsList({ pageSize: 100 }, { enabled: canViewGroups });
  const pending = usePendingCount({ enabled: isApprover });

  const list = usePageList({
    queryKey: iaaKeys.users(tenantId, { ...filters }),
    fetchPage: ({ page: p, pageSize: size }, signal) =>
      usersService.list(
        {
          q: filters.q || undefined,
          status: filters.status || undefined,
          role: filters.role || undefined,
          group: filters.group || undefined,
          sort: filters.sort,
          page: p,
          pageSize: size,
        },
        { signal },
      ),
    page,
    pageSize,
    setPage,
  });
  const filtered = Boolean(filters.q || filters.status || filters.role || filters.group);

  // Stable identity: TanStack renders `cell` functions as components, so a new array each render would remount every row's
  // cell (losing the open menu, dialogs and focus).
  const columns = useMemo(
    () => [
      {
        id: "name",
        header: "Name and email",
        sortDescFirst: false,
        meta: { className: "min-w-48 max-w-72" },
        cell: ({ row: { original: u } }) => (
          <span className="flex items-center gap-2">
            <PersonCell user={u} to={`/users/${u.userId}`} />
            {u.holdsPrivilegedAccess ? <PrivilegedMark /> : null}
          </span>
        ),
      },
      {
        id: "status",
        header: "Status",
        sortDescFirst: false,
        cell: ({ row: { original: u } }) => (
          <span className="flex flex-wrap items-center gap-1.5">
            <StatusChip status={u.status} />
            <InviteBadge user={u} />
          </span>
        ),
      },
      {
        id: "roles",
        header: "Roles",
        enableSorting: false,
        cell: ({ row: { original: u } }) => (
          <RoleChips roles={u.tenantRoles} truncated={u.tenantRolesTruncated === true} />
        ),
      },
      {
        id: "groups",
        header: "Groups",
        enableSorting: false,
        meta: { className: "tabular-nums" },
        cell: ({ row: { original: u } }) => u.groupCount ?? 0,
      },
      {
        id: "password",
        header: "Password",
        enableSorting: false,
        cell: ({ row: { original: u } }) => <PasswordState state={u.passwordState} />,
      },
      {
        id: "lastLoginAt",
        header: "Last sign-in",
        sortDescFirst: false,
        meta: { className: "text-muted-foreground" },
        cell: ({ row: { original: u } }) => <When value={u.lastLoginAt} />,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        enableSorting: false,
        meta: { className: "text-right" },
        cell: ({ row: { original: u } }) => <UserActions user={u} />,
      },
    ],
    [],
  );

  const onlyMe =
    !filtered &&
    list.data &&
    list.pagination.totalItems <= 1 &&
    list.data.items[0]?.userId === me?.user?.id;

  return (
    <AppPageLayout
      title="Users"
      description="People in this organization. Access comes from the roles assigned to them or to their groups."
      actions={
        <>
          {isApprover ? (
            <Button asChild variant="secondary">
              <Link to="/admin-changes">
                <ClipboardCheck aria-hidden="true" />
                Approval requests
                {pending.data ? (
                  <Badge tone="warning" aria-label={`${pending.data} pending`}>
                    {pending.data}
                  </Badge>
                ) : null}
              </Link>
            </Button>
          ) : null}
          {canManage ? (
            <Button onClick={() => setInviting(true)}>
              <UserPlus aria-hidden="true" />
              Invite user
            </Button>
          ) : null}
        </>
      }
    >
      <UsersGroupsTabs />
      <AccessSummaryStrip query={summary} canInvite={canManage} />

      <div className="mb-4 flex flex-wrap items-end gap-3">
        <div className="w-full sm:w-64">
          <label htmlFor="users-search" className="sr-only">
            Search users
          </label>
          <Input
            id="users-search"
            type="search"
            placeholder="Search name or email"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            autoComplete="off"
          />
        </div>
        <div className="w-40">
          <label htmlFor="users-status" className="sr-only">
            Status
          </label>
          <Select
            id="users-status"
            value={filters.status}
            onChange={(e) => update({ status: e.target.value })}
          >
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="invited">Invited</option>
            <option value="suspended">Suspended</option>
          </Select>
        </div>
        {canViewRoles ? (
          <div className="w-48">
            <label htmlFor="users-role" className="sr-only">
              Role
            </label>
            <Select
              id="users-role"
              value={filters.role}
              onChange={(e) => update({ role: e.target.value })}
            >
              <option value="">All roles</option>
              {(roles.data ?? []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </Select>
          </div>
        ) : null}
        {canViewGroups ? (
          <div className="w-48">
            <label htmlFor="users-group" className="sr-only">
              Group
            </label>
            <Select
              id="users-group"
              value={filters.group}
              onChange={(e) => update({ group: e.target.value })}
            >
              <option value="">All groups</option>
              {(groups.data?.items ?? []).map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </Select>
          </div>
        ) : null}
        {filtered ? (
          <Button
            variant="ghost"
            onClick={() => {
              setSearch("");
              reset();
            }}
          >
            Clear filters
          </Button>
        ) : null}
      </div>

      <QueryTable
        caption="Users"
        noun="users"
        height="auto"
        maxHeight="min(36rem, 70dvh)"
        query={list}
        columns={columns}
        getRowId={(u) => u.userId}
        sort={filters.sort}
        onSort={(s) => update({ sort: s === "name:asc" ? "" : s })}
        pagination={list.pagination}
        onPage={setPage}
        onPageSize={setPageSize}
        onRowClick={(u) => navigate(`/users/${u.userId}`)}
        rowLabel={(u) => `${u.name ?? u.email}, ${u.status}. Press Enter to open.`}
        emptyState={
          filtered ? (
            <EmptyState
              icon={Users}
              title="No users match"
              description="Try a different search or clear the filters."
              actions={
                <Button
                  variant="secondary"
                  onClick={() => {
                    setSearch("");
                    reset();
                  }}
                >
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={Users}
              title="You are the only member"
              description="Invite your team."
              actions={
                canManage ? <Button onClick={() => setInviting(true)}>Invite user</Button> : null
              }
            />
          )
        }
      />
      {onlyMe ? (
        <p className="mt-3 text-sm text-muted-foreground">
          You are the only member. Invite your team to get started.
        </p>
      ) : null}
      <p role="status" aria-live="polite" className="sr-only">
        {list.data ? `${list.data.items.length} users loaded` : ""}
      </p>

      {canManage ? <InviteUserDialog open={inviting} onOpenChange={setInviting} /> : null}
    </AppPageLayout>
  );
}
