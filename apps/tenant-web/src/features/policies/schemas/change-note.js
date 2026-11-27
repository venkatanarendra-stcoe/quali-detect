import { z } from "zod";

/** The change note of a policy write: 5 to 500 characters (the contract of `policyChangeNoteSchema` in `@qmentisai/shared`). */
export const CHANGE_NOTE_MIN = 5;
export const CHANGE_NOTE_MAX = 500;

export const changeNoteSchema = z
  .string()
  .trim()
  .min(CHANGE_NOTE_MIN, `Write at least ${CHANGE_NOTE_MIN} characters.`)
  .max(CHANGE_NOTE_MAX, `Use at most ${CHANGE_NOTE_MAX} characters.`);

/** The first problem of a note, or null. @param {string} note */
export function changeNoteProblem(note) {
  const parsed = changeNoteSchema.safeParse(note);
  return parsed.success ? null : parsed.error.issues[0].message;
}
