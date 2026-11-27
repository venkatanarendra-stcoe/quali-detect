import { Building2, Layers, Lock } from "lucide-react";
import { Badge } from "@/components/ui/badge.jsx";
import { describeError, isApiError } from "@/lib/api/index.js";
import { ROLE_CODES, ROLE_MESSAGES } from "../constants/index.js";

/** A permission key in mono, as everywhere identifiers are shown. @param {{ children: string }} props */
export function KeyText({ children }) {
  return <span className="font-mono text-[13px]">{children}</span>;
}

/** Organization or Workspace marker with text (never colour alone). @param {{ scope: "tenant" | "workspace" }} props */
export function ScopeMark({ scope }) {
  const tenant = scope === "tenant";
  const Icon = tenant ? Building2 : Layers;
  return (
    <Badge>
      <Icon aria-hidden="true" />
      {tenant ? "Organization" : "Workspace"}
    </Badge>
  );
}

/** "Privileged" marker with its sentence for assistive technology. */
export function PrivilegedMark() {
  return (
    <Badge tone="warning" title={ROLE_MESSAGES.privilegedKey}>
      <Lock aria-hidden="true" />
      Privileged
      <span className="sr-only">: {ROLE_MESSAGES.privilegedKey}</span>
    </Badge>
  );
}

/** A compact list of keys, mono, with an "and n more" tail. @param {{ keys: string[], max?: number, empty?: string }} props */
export function KeyList({ keys, max = 8, empty = "None" }) {
  if (keys.length === 0) return <span className="text-sm text-muted-foreground">{empty}</span>;
  const shown = keys.slice(0, max);
  return (
    <ul className="flex flex-wrap gap-1.5">
      {shown.map((key) => (
        <li key={key} className="rounded-sm border border-border px-1.5 py-0.5">
          <KeyText>{key}</KeyText>
        </li>
      ))}
      {keys.length > max ? (
        <li className="px-1 py-0.5 text-sm text-muted-foreground">and {keys.length - max} more</li>
      ) : null}
    </ul>
  );
}

/**
 * The sentence for a failed role write: the screens' own wording for the stable codes (never a permission key), the server's
 * message for the rest. @param {unknown} error
 */
export function describeRoleError(error) {
  if (!isApiError(error)) return describeError(error);
  switch (error.code) {
    case ROLE_CODES.conflict:
      return ROLE_MESSAGES.stale;
    case ROLE_CODES.nameTaken:
    case ROLE_CODES.nameReserved:
      return ROLE_MESSAGES.nameTaken;
    case ROLE_CODES.lastAdmin:
      return ROLE_MESSAGES.lastAdministrator;
    case ROLE_CODES.tooLarge:
      return ROLE_MESSAGES.tooLarge;
    case ROLE_CODES.escalation: {
      const names = error.details?.missingKeys;
      if (Array.isArray(names) && names.length > 0)
        return `${ROLE_MESSAGES.escalation} Not available to you: ${names.join(", ")}.`;
      const count = error.details?.missingCount;
      return count
        ? `${ROLE_MESSAGES.escalation} ${count} permissions are not available to you.`
        : ROLE_MESSAGES.escalation;
    }
    default:
      return describeError(error);
  }
}

/** The role is in use when anything is assigned to it. @param {any} role */
export const roleInUse = (role) => (role?.assignmentCount ?? 0) > 0;

/** Both scopes together, sorted. @param {any} role */
export const keysOfRole = (role) =>
  [...(role?.tenantPermissions ?? []), ...(role?.workspacePermissions ?? [])].sort();
