import { History } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button.jsx";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { useSession } from "@/features/auth/hooks/use-session.js";
import { REVISION_KINDS } from "../constants/index.js";
import { useRevisions } from "../hooks/use-roles.js";
import { KeyList } from "./role-bits.jsx";

const PAGE_SIZE = 10;
const when = (iso) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/**
 * T-56 revisions: newest first, with version, kind, who, when and the keys added and removed against the revision before it (read-only).
 * "Restore these permissions" loads that revision's keys into the editor, where they go through the same guards, preview and save.
 * @param {{ roleId: string, open: boolean, onOpenChange: (open: boolean) => void, onRestore?: (permissions: string[]) => void }} props
 */
export function RevisionsSheet({ roleId, open, onOpenChange, onRestore }) {
  const [page, setPage] = useState(1);
  const { me } = useSession();
  const query = useRevisions(roleId, { page, pageSize: PAGE_SIZE }, { enabled: open });
  const items = query.data?.items ?? [];
  const total = query.data?.pagination?.totalItems ?? 0;
  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent>
        <div className="space-y-1 pr-8">
          <SheetTitle className="text-lg font-semibold">Revisions</SheetTitle>
          <SheetDescription className="text-sm text-muted-foreground">
            Every change to this role, newest first. Revisions cannot be edited or removed.
          </SheetDescription>
        </div>
        {query.isPending ? (
          <div className="space-y-3" aria-busy="true">
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
            <span className="sr-only">Loading revisions</span>
          </div>
        ) : null}
        {query.isError ? (
          <QueryErrorState error={query.error} onRetry={() => query.refetch()} />
        ) : null}
        {query.data && items.length === 0 ? (
          <EmptyState
            icon={History}
            title="No revisions yet"
            description="Revisions are recorded from the first change."
          />
        ) : null}
        {items.length > 0 ? (
          <ol className="space-y-3">
            {items.map((r) => (
              <li key={r.version} className="space-y-2 rounded-md border border-border p-3">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <p className="text-sm font-semibold">
                    Version {r.version}{" "}
                    <span className="font-normal text-muted-foreground">
                      {REVISION_KINDS[r.changeKind] ?? r.changeKind}
                    </span>
                  </p>
                  <p className="text-xs text-muted-foreground">
                    {r.createdByUserId && r.createdByUserId === me?.user?.id
                      ? "You"
                      : "An administrator"}
                    , {when(r.createdAt)}
                  </p>
                </div>
                <p className="text-sm">{r.name}</p>
                <div className="space-y-1">
                  <p className="text-xs font-medium">Added</p>
                  <KeyList keys={r.addedKeys} max={12} />
                  <p className="text-xs font-medium">Removed</p>
                  <KeyList keys={r.removedKeys} max={12} />
                </div>
                {onRestore && r.changeKind !== "deleted" ? (
                  <Button variant="secondary" size="sm" onClick={() => onRestore(r.permissions)}>
                    Restore these permissions
                    <span className="sr-only"> from version {r.version}</span>
                  </Button>
                ) : null}
              </li>
            ))}
          </ol>
        ) : null}
        {total > PAGE_SIZE ? (
          <div className="flex items-center justify-between text-sm">
            <Button
              variant="ghost"
              size="sm"
              disabled={page <= 1}
              onClick={() => setPage(page - 1)}
            >
              Newer
            </Button>
            <span className="text-muted-foreground">
              Page {page} of {Math.ceil(total / PAGE_SIZE)}
            </span>
            <Button
              variant="ghost"
              size="sm"
              disabled={page * PAGE_SIZE >= total}
              onClick={() => setPage(page + 1)}
            >
              Older
            </Button>
          </div>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}
