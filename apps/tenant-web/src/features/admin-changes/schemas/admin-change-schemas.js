import { z } from "zod";

export const REQUEST_STATUS_FILTERS = Object.freeze([
  "pending",
  "approved",
  "rejected",
  "failed",
  "expired",
  "withdrawn",
  "all",
]);

/** `?status=` of the inbox (default Pending) and `?request=` (the open T-59 sheet). @param {URLSearchParams} params */
export function readInboxParams(params) {
  const status = params.get("status");
  const request = params.get("request");
  return {
    status: REQUEST_STATUS_FILTERS.includes(status) ? status : "pending",
    request: request && z.string().uuid().safeParse(request).success ? request : "",
  };
}

/** Reject needs a comment (SCREENS T-59). */
export const rejectSchema = z.object({
  comment: z
    .string()
    .trim()
    .min(5, "Write at least 5 characters.")
    .max(500, "Use at most 500 characters."),
});
