import { Lock, TriangleAlert } from "lucide-react";
import { Link } from "react-router";
import { Skeleton } from "@/components/ui/skeleton.jsx";

function Tile({ label, value, children }) {
  return (
    <li className="min-w-0 rounded-md border border-border bg-card p-3">
      <h3 className="truncate text-xs font-medium text-muted-foreground" title={label}>
        {label}
      </h3>
      <p className="mt-1 text-xl leading-7 font-semibold tabular-nums">{value}</p>
      {children}
    </li>
  );
}

/**
 * T-09 read-only access summary (`GET /access/summary`). Advisory: when the call fails the strip says "Summary unavailable" and the
 * table below keeps working. Holders of privileged access are listed by name only when the server sent names (`user.view`).
 * @param {{ query: { data?: any, isPending: boolean, isError: boolean }, canInvite: boolean }} props
 */
export function AccessSummaryStrip({ query, canInvite }) {
  if (query.isPending)
    return (
      <div role="status" aria-busy="true" className="mb-4 grid grid-cols-2 gap-2 lg:grid-cols-6">
        <span className="sr-only">Loading access summary…</span>
        {Array.from({ length: 6 }, (_, i) => (
          <Skeleton key={i} className="h-20" />
        ))}
      </div>
    );
  if (query.isError || !query.data)
    return (
      <p
        role="status"
        className="mb-4 rounded-md border border-border bg-card px-3 py-2 text-sm text-muted-foreground"
      >
        Summary unavailable. The list below is not affected.
      </p>
    );
  const s = query.data;
  const holders = s.privilegedHolders?.users ?? [];
  return (
    <section aria-label="Access summary" className="mb-4 space-y-3">
      {s.singleAdministrator ? (
        <p
          role="status"
          className="flex items-start gap-2 rounded-md border border-border-strong bg-secondary px-3 py-2 text-sm"
          data-testid="single-admin-banner"
        >
          <TriangleAlert
            aria-hidden="true"
            className="mt-0.5 size-4 shrink-0 text-status-warning"
          />
          <span>
            Your organization has one administrator. Privileged changes are not second-person
            approved. Add a second administrator.
            {canInvite ? (
              <>
                {" "}
                <Link to="/users?invite=1" className="underline underline-offset-2">
                  Invite someone
                </Link>
              </>
            ) : null}
          </span>
        </p>
      ) : null}
      <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
        <Tile label="Active members" value={s.counts?.active ?? 0} />
        <Tile label="Pending invitations" value={s.counts?.invited ?? 0} />
        <Tile label="Holders of privileged access" value={s.privilegedHolders?.count ?? 0}>
          {holders.length > 0 ? (
            <details className="mt-1 text-xs text-muted-foreground">
              <summary className="cursor-pointer rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring">
                <Lock aria-hidden="true" className="mr-1 inline size-3" />
                Show names
              </summary>
              <ul className="mt-1 space-y-0.5">
                {holders.map((h) => (
                  <li key={h.userId} className="truncate" title={h.name}>
                    {h.name}
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </Tile>
        {s.noAssignment !== undefined ? (
          <Tile label="No access assigned" value={s.noAssignment} />
        ) : null}
        {s.expiringWithin14Days !== undefined ? (
          <Tile label="Access ending within 14 days" value={s.expiringWithin14Days} />
        ) : null}
        {s.notSignedIn90Days !== undefined ? (
          <Tile label="Not signed in for 90 days" value={s.notSignedIn90Days} />
        ) : null}
      </ul>
    </section>
  );
}
