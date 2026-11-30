import { History } from "lucide-react";
import { useState } from "react";
import { Pager } from "@/components/common/pager.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { usePolicyVersions } from "../hooks/use-policies.js";
import { formatValue } from "../services/policy-mapper.js";

const when = (iso) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const PAGE_SIZE = 10;

function Change({ change }) {
  const def = change.meta ?? { unit: change.unit };
  const say = (value) => (value === null ? "platform default" : formatValue(def, value));
  return (
    <li className="text-sm">
      <span className="font-medium">{change.label}</span>{" "}
      <span className="text-muted-foreground tabular-nums">
        {say(change.from)} to {say(change.to)}
      </span>
    </li>
  );
}

/**
 * Version history (T-62), read only, newest first: who, when, the note and what each version changed (a before and after of the
 * values, worked out from the stored values of the version and the one before it).
 * @param {{ workspaceId?: string | null, domain?: "approval" | "access" }} props
 */
export function VersionsPanel({ workspaceId = null, domain = "approval" }) {
  const [page, setPage] = useState(1);
  const query = usePolicyVersions(workspaceId, { page, pageSize: PAGE_SIZE }, { domain });
  if (query.isPending)
    return (
      <div role="status" aria-busy="true" className="space-y-3">
        <span className="sr-only">Loading versions…</span>
        {[0, 1, 2].map((i) => (
          <Skeleton key={i} className="h-20 w-full" />
        ))}
      </div>
    );
  if (query.isError) return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  const items = query.data.items;
  if (items.length === 0)
    return (
      <EmptyState
        icon={History}
        title="No versions yet"
        description="The policy has never been changed, so the platform defaults apply."
      />
    );
  return (
    <div>
      <ol className="space-y-3" aria-label="Policy versions, newest first">
        {items.map((row) => (
          <li key={row.version} className="rounded-md border border-border bg-card p-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <p className="font-medium">Version {row.version}</p>
              <p className="text-xs text-muted-foreground">
                {row.createdBy?.name ?? "Someone who has left"} ·{" "}
                <time dateTime={row.createdAt}>{when(row.createdAt)}</time>
              </p>
            </div>
            <p className="mt-1 text-sm">{row.changeNote}</p>
            {row.adminChangeRequestId ? (
              <p className="mt-1 text-xs text-muted-foreground">
                Approved by a second administrator.
              </p>
            ) : null}
            {row.changes.length > 0 ? (
              <ul className="mt-2 space-y-0.5 border-t border-border pt-2">
                {row.changes.map((c) => (
                  <Change key={c.field} change={c} />
                ))}
              </ul>
            ) : row.diffUnknown ? (
              <p className="mt-2 border-t border-border pt-2 text-xs text-muted-foreground">
                The earlier version is on the next page.
              </p>
            ) : (
              <p className="mt-2 border-t border-border pt-2 text-xs text-muted-foreground">
                No setting differs from the version before.
              </p>
            )}
          </li>
        ))}
      </ol>
      <Pager pagination={query.data.pagination} onPage={setPage} />
    </div>
  );
}
