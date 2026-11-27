import { useNavigate } from "react-router";
import { toast } from "sonner";

/**
 * A privileged mutation answers `202 { requestId, status: "pending" }` instead of executing (SPEC 7.2).
 * @param {any} result
 * @returns {boolean}
 */
export const isPendingApproval = (result) =>
  Boolean(result) &&
  typeof result === "object" &&
  typeof result.requestId === "string" &&
  result.status === "pending";

/** Returns `(requestId) => void`: the "request created" toast with a link to the request (T-59 opens over the inbox). */
export function useNotifyPendingApproval() {
  const navigate = useNavigate();
  return (requestId) =>
    toast.success("Request created", {
      description: "A second administrator must approve it before anything changes.",
      action: {
        label: "View request",
        onClick: () => navigate(`/admin-changes?request=${encodeURIComponent(requestId)}`),
      },
    });
}
