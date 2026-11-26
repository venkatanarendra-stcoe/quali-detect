import { z } from "zod";

export const groupSchema = z.object({
  name: z.string().trim().min(1, "Enter a group name.").max(80, "Use at most 80 characters."),
  description: z.string().trim().max(300, "Use at most 300 characters.").optional(),
});
