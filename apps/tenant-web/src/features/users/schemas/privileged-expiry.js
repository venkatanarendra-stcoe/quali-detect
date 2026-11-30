import { isPrivilegedRole } from "@/features/admin-changes/constants/index.js";

/**
 * The Access policy limit on privileged assignments (`accessPolicy.privilegedAssignmentMaxDays` of `GET /access/summary`), as usability
 * hints for the screens that assign a role. The API enforces it (409 `POLICY_VIOLATION`); nothing here is a security check.
 */

/**
 * Whether a role carries privileged access: `"yes"`, `"no"`, or `"unknown"` when the role DTO carries neither the server's flag nor any key
 * (then the screens say "if this role is privileged" and rely on the server's refusal).
 * @param {any} role @returns {"yes" | "no" | "unknown"}
 */
export function privilegedState(role) {
  if (!role) return "no";
  const known =
    typeof role.privileged === "boolean" ||
    Array.isArray(role.tenantPermissions) ||
    Array.isArray(role.workspacePermissions);
  if (!known) return "unknown";
  return isPrivilegedRole(role) ? "yes" : "no";
}

const pad = (n) => String(n).padStart(2, "0");

/** The last date (UTC, `YYYY-MM-DD`) an expiry may have for a limit of `days` days. @param {number} days */
export const maxExpiryDate = (days) =>
  new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);

/** The last local date and time (`YYYY-MM-DDTHH:mm`, for a datetime-local field), a minute inside the limit. @param {number} days */
export function maxExpiryDateTime(days) {
  const d = new Date(Date.now() + days * 86_400_000 - 60_000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** @param {number} days */
export const daysText = (days) => `${days} ${days === 1 ? "day" : "days"}`;

/**
 * The line under the expiry field when a limit applies.
 * @param {number} days @param {"yes" | "no" | "unknown"} state
 */
export const expiryHelp = (days, state) =>
  state === "yes"
    ? `This role gives privileged access. Your organization requires it to expire within ${daysText(days)}.`
    : `If this role gives privileged access, your organization requires it to expire within ${daysText(days)}.`;

/** The problem with an expiry for a privileged role under a limit, or `null`. @param {string} value @param {number} days @param {"date" | "datetime"} kind */
export function expiryProblem(value, days, kind = "date") {
  if (!value)
    return `Privileged access must expire within ${daysText(days)}. Choose an expiry date.`;
  const max = kind === "date" ? maxExpiryDate(days) : maxExpiryDateTime(days);
  return value > max ? `Choose a date no more than ${daysText(days)} from today.` : null;
}
