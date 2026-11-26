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

const PASSWORD = {
  set: "Set",
  pending: "Pending link",
  none: "Not set",
};
/** @param {{ state?: string }} props */
export function PasswordState({ state }) {
  return <span>{PASSWORD[state] ?? "Not set"}</span>;
}

/** Role names as chips, capped with "+n". @param {{ roles: Array<{ id: string, name: string }>, max?: number }} props */
export function RoleChips({ roles = [], max = 2 }) {
  if (roles.length === 0) return <span className="text-muted-foreground">No access</span>;
  const shown = roles.slice(0, max);
  const rest = roles.length - shown.length;
  return (
    <span className="flex flex-wrap items-center gap-1">
      {shown.map((role) => (
        <Badge key={role.id} className="max-w-40 truncate" title={role.name}>
          {role.name}
        </Badge>
      ))}
      {rest > 0 ? (
        <span
          className="text-xs text-muted-foreground"
          title={roles
            .slice(max)
            .map((r) => r.name)
            .join(", ")}
        >
          +{rest}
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
