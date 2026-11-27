import { reviewApproveCombination } from "@qmentisai/shared";
import { UsersRound } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { useEffectivePolicy, useRoleCombinationScan } from "../hooks/use-policies.js";
import { Banner } from "./policy-bits.jsx";

/** The plain sentence of the remediation panel (nothing is ever changed automatically). */
export const ROLE_COMBINATION_SENTENCE =
  "These roles already combine review and approve. They keep working; remove one of the permissions to comply. Nothing was changed automatically.";

/**
 * The roles that already combine reviewing findings with approving or rejecting them, each with a link to its editor (a built-in role cannot
 * be edited: it is marked and not linked). The caller passes the rows (the `warnings` of a write, or the scan route's list).
 * @param {{ roles: Array<{ roleId: string, name: string, kind: "custom" | "built_in", keys: string[], assignmentCount: number }>, truncated?: boolean, title?: string }} props
 */
export function RoleCombinationPanel({ roles, truncated = false, title }) {
  if (roles.length === 0)
    return (
      <p className="text-sm text-muted-foreground" role="status">
        No existing role combines review and approve.
      </p>
    );
  return (
    <div className="space-y-2" data-testid="role-combination-panel">
      <Banner title={title ?? "Some roles already combine review and approve"} role="status">
        {ROLE_COMBINATION_SENTENCE}
      </Banner>
      <ul
        className="divide-y divide-border rounded-md border border-border bg-card"
        aria-label="Roles that combine review and approve"
      >
        {roles.map((role) => (
          <li
            key={role.roleId}
            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-sm"
          >
            <span className="flex min-w-0 items-center gap-2">
              {role.kind === "custom" ? (
                <Link
                  to={`/roles/${role.roleId}`}
                  className="truncate font-medium underline-offset-2 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {role.name}
                </Link>
              ) : (
                <span className="truncate font-medium">{role.name}</span>
              )}
              <Badge>{role.kind === "custom" ? "Custom" : "Built-in, cannot be edited"}</Badge>
            </span>
            <span className="text-xs text-muted-foreground">
              {role.assignmentCount} {role.assignmentCount === 1 ? "assignment" : "assignments"}
            </span>
          </li>
        ))}
      </ul>
      {truncated ? (
        <p className="text-xs text-muted-foreground">
          Only the first {roles.length} roles are listed.
        </p>
      ) : null}
    </div>
  );
}

/**
 * The explainer row's way into the scan: a button that reads the scan route when opened and shows the same panel. Rendered only while the
 * review-and-approve rule is in effect.
 */
export function RoleCombinationDisclosure() {
  const [open, setOpen] = useState(false);
  const scan = useRoleCombinationScan({ enabled: open });
  return (
    <div className="mt-2 space-y-2">
      <Button
        type="button"
        size="sm"
        variant="secondary"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        data-testid="role-scan-toggle"
      >
        <UsersRound aria-hidden="true" />
        {open ? "Hide roles that combine them" : "Show roles that combine them"}
      </Button>
      {open ? (
        scan.isPending ? (
          <p role="status" className="text-sm text-muted-foreground">
            Checking roles…
          </p>
        ) : scan.isError ? (
          <p role="alert" className="text-sm text-status-danger">
            The roles could not be listed. Try again later.
          </p>
        ) : (
          <RoleCombinationPanel
            roles={scan.data.reviewApproveRoles}
            truncated={scan.data.truncated}
          />
        )
      ) : null}
    </div>
  );
}

/**
 * The note of the role editor: shown only when this role's keys combine review with approve or reject AND the organization's rule is in effect
 * (read from the explainer, which needs the view permission; without it nothing is shown). The shared helper is the one definition of the combination.
 * @param {{ keys: readonly string[] }} props
 */
export function RoleCombinationNote({ keys }) {
  const can = useCan();
  const combines = reviewApproveCombination(keys).length > 0;
  const policy = useEffectivePolicy(null, { enabled: combines && can("tenant_policy.view") });
  const ruleOn =
    policy.data?.rows.find((r) => r.field === "forbidReviewApproveRoleCombination")?.effective ===
    true;
  if (!combines || !ruleOn) return null;
  return (
    <div className="mb-4" data-testid="role-combination-note">
      <Banner title="This role combines review and approve" role="status">
        The organization&apos;s policy does not allow one role to review findings and also approve
        or reject them. This role keeps working; remove one of the permissions to comply. Nothing
        was changed automatically.
      </Banner>
    </div>
  );
}
