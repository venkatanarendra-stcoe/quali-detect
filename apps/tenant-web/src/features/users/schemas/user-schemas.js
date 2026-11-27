import { z } from "zod";

/** T-11: work email and full name only. No role, no workspace (an invitation is inert; SCREENS O-4). The server validates again. */
export const inviteSchema = z.object({
  email: z
    .string()
    .trim()
    .min(1, "Enter a work email address.")
    .max(254, "Use at most 254 characters.")
    .email("Enter a valid email address."),
  name: z
    .string()
    .trim()
    .min(1, "Enter the person's full name.")
    .max(120, "Use at most 120 characters."),
});

/** The platform floor of the Local provider (SPEC 6.2 Access): 12 to 128 characters. Nothing else is revealed. */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 128;

/** T-53. The only rule shown is the floor; the server may enforce more and answers with the one generic failure. */
export const acceptInvitationSchema = z
  .object({
    password: z
      .string()
      .min(PASSWORD_MIN, `Use at least ${PASSWORD_MIN} characters.`)
      .max(PASSWORD_MAX, `Use at most ${PASSWORD_MAX} characters.`),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, {
    path: ["confirm"],
    message: "The passwords do not match.",
  });

/** A hint that never leaks policy beyond the floor: it is length only. @param {string} password */
export function lengthHint(password) {
  const n = password.length;
  if (n === 0) return { level: 0, text: `At least ${PASSWORD_MIN} characters.` };
  if (n < PASSWORD_MIN)
    return { level: 1, text: `${PASSWORD_MIN - n} more to reach ${PASSWORD_MIN} characters.` };
  if (n < 16) return { level: 2, text: "Long enough." };
  return { level: 3, text: "Long enough. Longer is stronger." };
}

export const USER_STATUSES = Object.freeze(["active", "invited", "suspended"]);
export const USER_SORTS = Object.freeze(["name", "status", "lastLoginAt"]);

/** Reads and validates the list filters from the URL (a malformed value falls back; nothing invalid reaches the API). @param {URLSearchParams} params */
export function readUserFilters(params) {
  const status = params.get("status");
  const [field, dir] = (params.get("sort") ?? "").split(":");
  const uuid = z.string().uuid();
  const role = params.get("role");
  const group = params.get("group");
  return {
    q: (params.get("q") ?? "").slice(0, 100),
    status: USER_STATUSES.includes(status) ? status : "",
    role: role && uuid.safeParse(role).success ? role : "",
    group: group && uuid.safeParse(group).success ? group : "",
    sort: USER_SORTS.includes(field) ? `${field}:${dir === "desc" ? "desc" : "asc"}` : "name:asc",
  };
}

/** Assign-role sheet (T-10): a role and an optional expiry in the future. */
export const assignRoleSchema = z.object({
  roleId: z.string().min(1, "Choose a role."),
  expiresAt: z
    .string()
    .optional()
    .refine((v) => !v || new Date(v).getTime() > Date.now(), "Choose a date in the future."),
});
