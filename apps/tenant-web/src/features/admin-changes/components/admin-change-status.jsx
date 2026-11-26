import { Ban, CircleCheck, CircleX, Clock, Hourglass, TriangleAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge.jsx";
import { ADMIN_CHANGE_STATUSES } from "../constants/index.js";

const ICONS = {
  pending: Hourglass,
  approved: CircleCheck,
  rejected: CircleX,
  withdrawn: Ban,
  expired: Clock,
  failed: TriangleAlert,
};

/** Status chip of a request: icon plus text, never colour alone. @param {{ status: string }} props */
export function AdminChangeStatus({ status }) {
  const meta = ADMIN_CHANGE_STATUSES[status] ?? { label: status, tone: "neutral" };
  const Icon = ICONS[status] ?? Clock;
  return (
    <Badge tone={meta.tone}>
      <Icon aria-hidden="true" />
      {meta.label}
    </Badge>
  );
}
