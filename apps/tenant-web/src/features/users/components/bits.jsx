import { Lock } from "lucide-react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge.jsx";
import { absoluteTime, relativeTime } from "@/features/executions/components/execution-bits.jsx";
import { cn } from "@/lib/cn.js";

/** Name over email; the name is null for a pending invitation (the tenant never sees it before acceptance). Untrusted text: plain. */
export function PersonCell({ user, to }) {
  const title = user.name ?? user.email;
  return (
    <span className="flex min-w-0 flex-col">
      {to ? (
        <Link
          to={to}
          className="truncate font-medium outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
          title={title}
        >
          {title}
        </Link>
      ) : (
        <span className="truncate font-medium" title={title}>
          {title}
        </span>
      )}
      {user.name ? (
        <span className="truncate text-xs text-muted-foreground" title={user.email}>
          {user.email}
        </span>
      ) : (
        <span className="text-xs text-muted-foreground">Name appears after acceptance</span>
      )}
    </span>
  );
}

/** The small lock the SCREENS ask for: accessible name "Holds privileged access". */
export function PrivilegedMark() {
  return (
    <span title="Holds privileged access" className="inline-flex">
      <Lock aria-hidden="true" className="size-3.5 text-muted-foreground" />
      <span className="sr-only">Holds privileged access</span>
    </span>
  );
}

/**
 * "Invite pending" / "Invite expired" from the real DTO field `invitation.status` (this organization's setup link of an invited member).
 * Nothing is drawn for any other state.
 * @param {{ user: { invitation?: { status?: string } } }} props
 */
export function InviteBadge({ user }) {
  const status = user.invitation?.status;
  if (status === "pending") return <Badge variant="neutral">Invite pending</Badge>;
  if (status === "expired") return <Badge variant="warning">Invite expired</Badge>;
  return null;
}

const PASSWORD = {
  set: "Set",
  pending: "Pending link",
  none: "Not set",
};
/** @param {{ state?: string }} props */
export function PasswordState({ state }) {
  return <span>{PASSWORD[state] ?? "Not set"}</span>;
}

/**
 * Organization-level role names as chips, capped with "+n" (`truncated`: the server cut the list, so the count reads "+n or more").
 * Workspace roles are not in this list, so an empty list reads "No organization role", never "no access".
 * @param {{ roles: Array<{ id: string, name: string }>, max?: number, truncated?: boolean }} props
 */
export function RoleChips({ roles = [], max = 2, truncated = false }) {
  if (roles.length === 0)
    return <span className="text-muted-foreground">No organization role</span>;
  const shown = roles.slice(0, max);
  const rest = roles.length - shown.length;
  return (
    <span className="flex flex-wrap items-center gap-1">
      {shown.map((role) => (
        <Badge key={role.id} className="max-w-40 truncate" title={role.name}>
          {role.name}
        </Badge>
      ))}
      {rest > 0 || truncated ? (
        <span
          className="text-xs text-muted-foreground"
          title={roles
            .slice(max)
            .map((r) => r.name)
            .join(", ")}
        >
          +{rest}
          {truncated ? "+" : null}
        </span>
      ) : null}
    </span>
  );
}

/** Absolute time with the relative form in the tooltip; null is "Never". */
export function When({ value, empty = "Never", className }) {
  if (!value) return <span className={cn("text-muted-foreground", className)}>{empty}</span>;
  return (
    <time dateTime={value} title={relativeTime(value)} className={className}>
      {absoluteTime(value, { dateStyle: "medium" })}
    </time>
  );
}
