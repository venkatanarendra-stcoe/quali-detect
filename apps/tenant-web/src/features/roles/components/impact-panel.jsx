import { TriangleAlert } from "lucide-react";
import { useId } from "react";
import { Button } from "@/components/ui/button.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { describeError } from "@/lib/api/index.js";
import { ROLE_MESSAGES, WARNING_TEXT } from "../constants/index.js";
import { KeyList, PrivilegedMark } from "./role-bits.jsx";

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

/**
 * T-54 impact preview: who is affected by the proposed key set, the keys added and removed, who would gain a privileged key, the server's
 * advisory warnings, and the confirmation that the change takes effect immediately. Counts and key names only: the API never names a person.
 * @param {{ query: { isPending: boolean, isError: boolean, error: unknown, data?: any }, confirmed: boolean, onConfirmed: (v: boolean) => void, inUse: boolean, onRetry?: () => void }} props
 */
export function ImpactPanel({ query, confirmed, onConfirmed, inUse, onRetry }) {
  const confirmId = useId();
  return (
    <section
      aria-labelledby={`${confirmId}-title`}
      className="space-y-3 rounded-md border border-border-strong bg-card p-4"
    >
      <h3 id={`${confirmId}-title`} className="text-base font-semibold">
        Impact of this change
      </h3>
      {query.isPending ? (
        <div className="space-y-2" aria-busy="true">
          <Skeleton className="h-4 w-2/3" />
          <Skeleton className="h-4 w-1/2" />
          <span className="sr-only">Loading the impact</span>
        </div>
      ) : null}
      {query.isError ? (
        <div role="alert" className="space-y-2 text-sm">
          <p className="text-status-danger">{describeError(query.error)}</p>
          {onRetry ? (
            <Button variant="secondary" size="sm" onClick={onRetry}>
              Try again
            </Button>
          ) : null}
        </div>
      ) : null}
      {query.data ? (
        <div className="space-y-3 text-sm">
          <p>
            {inUse || query.data.affected.users + query.data.affected.groups > 0
              ? `This change affects ${plural(query.data.affected.users, "person", "people")} and ${plural(query.data.affected.groups, "group", "groups")} immediately.`
              : "Nobody holds this role yet, so nothing changes for anyone."}
          </p>
          <div className="space-y-1">
            <p className="font-medium">Added permissions</p>
            <KeyList keys={query.data.addedKeys} max={30} empty="None" />
          </div>
          <div className="space-y-1">
            <p className="font-medium">Removed permissions</p>
            <KeyList keys={query.data.removedKeys} max={30} empty="None" />
          </div>
          {query.data.privilegedAddedKeys.length > 0 ? (
            <p className="flex flex-wrap items-center gap-2">
              <PrivilegedMark />
              <span>
                {plural(query.data.usersGainingPrivilegedKeys, "person", "people")} would gain
                privileged access.
              </span>
            </p>
          ) : null}
          {query.data.usersLosingKeys > 0 ? (
            <p>
              {plural(query.data.usersLosingKeys, "person", "people")} would lose access they only
              have through this role.
            </p>
          ) : null}
          {query.data.notGrantableKeys.length > 0 ? (
            <p role="alert" className="flex items-start gap-2 text-status-danger">
              <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              <span>
                {ROLE_MESSAGES.escalation}{" "}
                {plural(query.data.notGrantableKeys.length, "permission is", "permissions are")} not
                available to you.
              </span>
            </p>
          ) : null}
          {query.data.requiresApproval ? (
            <p className="flex items-start gap-2 text-status-warning">
              <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
              <span>{ROLE_MESSAGES.approvalRequired}</span>
            </p>
          ) : null}
          {query.data.warnings
            .filter((w) => w.kind !== "privileged")
            .map((w) => (
              <p key={w.kind} className="text-muted-foreground">
                {WARNING_TEXT[w.kind] ?? w.kind}{" "}
                <span className="font-mono text-[13px]">{w.keys.join(", ")}</span>
              </p>
            ))}
          {inUse ? (
            <div className="flex items-start gap-2">
              <input
                id={confirmId}
                type="checkbox"
                className="mt-0.5 size-4 accent-[var(--primary)]"
                checked={confirmed}
                onChange={(e) => onConfirmed(e.target.checked)}
              />
              <label htmlFor={confirmId}>{ROLE_MESSAGES.immediate}</label>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
