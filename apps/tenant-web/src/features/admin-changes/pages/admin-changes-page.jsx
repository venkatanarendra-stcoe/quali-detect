import { AppPageLayout } from "@qmentisai/ui";
import { ClipboardCheck, PowerOff } from "lucide-react";
import { useCallback, useMemo, useRef } from "react";
import { Link } from "react-router";
import { QueryTable } from "@/components/common/query-table.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { Select } from "@/components/ui/select.jsx";
import { useTenantId } from "@/features/auth/hooks/use-session.js";
import { absoluteTime, relativeTime } from "@/features/executions/components/execution-bits.jsx";
import { iaaKeys } from "@/features/users/hooks/use-users.js";
import { useListParams, usePageList } from "@/hooks/use-page-list.js";
import { AdminChangeSheet } from "../components/admin-change-sheet.jsx";
import { AdminChangeStatus } from "../components/admin-change-status.jsx";
import { ADMIN_CHANGE_KINDS } from "../constants/index.js";
import { readInboxParams } from "../schemas/admin-change-schemas.js";
import { adminChangesService } from "../services/admin-changes-service.js";

const STATUS_LABELS = {
  pending: "Pending",
  approved: "Approved",
  rejected: "Rejected",
  failed: "Failed",
  expired: "Expired",
  withdrawn: "Withdrawn",
  all: "All",
};

/**
 * T-58 Admin-change inbox. Holders of the approve key see every request; anyone else sees only the requests they filed (the API
 * decides, the page just lists what it returns). The open request is `?request=<id>` so a link from a toast lands on T-59. A 404 of
 * the list is "the module is not turned on", shown as such and never as an error.
 */
export function AdminChangesPage() {
  const tenantId = useTenantId();
  const { searchParams, update, page, pageSize, setPage, setPageSize } = useListParams();
  const { status, request } = readInboxParams(searchParams);
  const originRef = useRef(null);

  const list = usePageList({
    queryKey: iaaKeys.changes(tenantId, "list", { status }),
    fetchPage: ({ page: p, pageSize: size }, signal) =>
      adminChangesService.list({ status, page: p, pageSize: size }, { signal }),
    page,
    pageSize,
    setPage,
  });
  const off = list.isError && list.error?.status === 404;

  const open = useCallback(
    (id, element) => {
      originRef.current = element ?? document.activeElement;
      update({ request: id }, { replace: false });
    },
    [update],
  );
  const close = () => {
    update({ request: "" }, { replace: false });
    queueMicrotask(() => originRef.current?.focus?.());
  };

  // Stable identity (TanStack renders `cell` functions as components: a new array each render remounts the cells and drops focus).
  const columns = useMemo(
    () => [
      {
        id: "requestedAt",
        header: "Requested",
        enableSorting: false,
        meta: { className: "whitespace-nowrap" },
        cell: ({ row: { original: r } }) => (
          <time dateTime={r.requestedAt} title={absoluteTime(r.requestedAt)}>
            {relativeTime(r.requestedAt)}
          </time>
        ),
      },
      {
        id: "kind",
        header: "Kind",
        enableSorting: false,
        cell: ({ row: { original: r } }) => ADMIN_CHANGE_KINDS[r.kind] ?? r.kind,
      },
      {
        id: "summary",
        header: "Summary",
        enableSorting: false,
        meta: { className: "min-w-64 max-w-md" },
        cell: ({ row: { original: r } }) => (
          <button
            type="button"
            onClick={(e) => open(r.id, e.currentTarget)}
            className="max-w-full truncate text-left font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
            title={r.summary}
          >
            {r.summary}
          </button>
        ),
      },
      {
        id: "requestedBy",
        header: "Requested by",
        enableSorting: false,
        cell: ({ row: { original: r } }) => r.requestedBy?.name ?? "—",
      },
      {
        id: "status",
        header: "Status",
        enableSorting: false,
        cell: ({ row: { original: r } }) => <AdminChangeStatus status={r.status} />,
      },
      {
        id: "expiresAt",
        header: "Expires",
        enableSorting: false,
        meta: { className: "whitespace-nowrap text-muted-foreground" },
        cell: ({ row: { original: r } }) => (
          <time dateTime={r.expiresAt} title={absoluteTime(r.expiresAt)}>
            {r.status === "pending"
              ? relativeTime(r.expiresAt)
              : absoluteTime(r.expiresAt, { dateStyle: "medium" })}
          </time>
        ),
      },
    ],
    [open],
  );

  return (
    <AppPageLayout
      title="Approval requests"
      description="Changes that need a second administrator before they take effect."
      breadcrumb={
        <nav aria-label="Breadcrumb">
          <Link to="/users" className="text-muted-foreground underline-offset-2 hover:underline">
            Users
          </Link>
        </nav>
      }
    >
      {off ? (
        <EmptyState
          icon={PowerOff}
          title="Approval requests are not turned on"
          description="Second-administrator approval is not enabled for this platform yet, so privileged changes apply immediately."
        />
      ) : (
        <>
          <div className="mb-4 w-48">
            <label htmlFor="inbox-status" className="sr-only">
              Status
            </label>
            <Select
              id="inbox-status"
              value={status}
              onChange={(e) =>
                update({ status: e.target.value === "pending" ? "" : e.target.value })
              }
            >
              {Object.entries(STATUS_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </div>
          <QueryTable
            caption="Approval requests"
            noun="requests"
            height="auto"
            maxHeight="min(36rem, 70dvh)"
            query={list}
            columns={columns}
            getRowId={(r) => r.id}
            pagination={list.pagination}
            onPage={setPage}
            onPageSize={setPageSize}
            onRowClick={(r) => open(r.id)}
            rowLabel={(r) =>
              `${r.summary}, ${STATUS_LABELS[r.status] ?? r.status}. Press Enter to open.`
            }
            emptyState={
              <EmptyState
                icon={ClipboardCheck}
                title={status === "pending" ? "Nothing is waiting for approval" : "No requests"}
                description={
                  status === "pending"
                    ? "Requests that need a second administrator appear here."
                    : "No requests have this status."
                }
              />
            }
          />
        </>
      )}
      <AdminChangeSheet requestId={request} onClose={close} />
    </AppPageLayout>
  );
}
