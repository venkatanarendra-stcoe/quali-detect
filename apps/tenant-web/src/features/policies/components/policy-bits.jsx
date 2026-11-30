import { Boxes, Building2, CircleSlash, Info, Lock, TriangleAlert } from "lucide-react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import {
  NOT_AVAILABLE_YET,
  NOT_ENFORCED_COPY,
  NOT_ENFORCED_YET,
  SOURCE_LABELS,
} from "../constants/index.js";

/** Capitalizes the first letter (the API's reasons arrive after a colon, in lower case). @param {string} text */
const sentence = (text) => text.charAt(0).toUpperCase() + text.slice(1);

const SOURCE_ICONS = { floor: Lock, tenant: Building2, workspace: Boxes };

/** Which layer won (icon plus words, never colour alone). @param {{ source: "floor" | "tenant" | "workspace" | null }} props */
export function SourceBadge({ source }) {
  if (!source) return <span className="text-muted-foreground">-</span>;
  const Icon = SOURCE_ICONS[source] ?? Lock;
  return (
    <Badge>
      <Icon aria-hidden="true" />
      {SOURCE_LABELS[source] ?? source}
    </Badge>
  );
}

/** "Not available yet" with its reason; used wherever a value the platform cannot honour is shown. @param {{ reason?: string | null, className?: string }} props */
export function NotAvailableYet({ reason, className = "" }) {
  return (
    <span className={`block text-sm ${className}`}>
      <span className="font-medium">{NOT_AVAILABLE_YET}</span>
      {reason ? (
        <span className="block text-xs text-muted-foreground">
          {sentence(reason.replace(/^Not available yet:?\s*/i, ""))}
        </span>
      ) : null}
    </span>
  );
}

/** A quiet notice with an info icon. @param {{ children: any, id?: string }} props */
export function InfoNote({ children, id }) {
  return (
    <p id={id} className="flex items-start gap-1.5 text-sm text-muted-foreground">
      <Info aria-hidden="true" className="mt-0.5 size-4 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

/** A warning banner (clamped values, stale policy). @param {{ title?: string, children: any, actions?: any, role?: "alert" | "status" }} props */
export function Banner({ title, children, actions, role = "alert" }) {
  return (
    <div
      role={role}
      className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-border-strong bg-secondary px-3 py-2 text-sm"
    >
      <span className="flex min-w-0 flex-1 items-start gap-2">
        <TriangleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-status-warning" />
        <span className="min-w-0">
          {title ? <span className="block font-medium">{title}</span> : null}
          <span className="block text-muted-foreground">{children}</span>
        </span>
      </span>
      {actions}
    </div>
  );
}

/** The 202 state: a request was created and nothing changed yet (the same pattern as a privileged grant). @param {{ request: { requestId: string, expiresAt?: string | null }, onDismiss: () => void }} props */
export function RequestCreated({ request, onDismiss }) {
  return (
    <div
      role="status"
      className="space-y-2 rounded-md border border-border-strong bg-card px-3 py-3 text-sm"
    >
      <p className="font-medium">Request created</p>
      <p className="text-muted-foreground">
        A second administrator must approve it before anything changes. The policy stays as it is
        until then.
        {request.expiresAt
          ? ` The request expires ${new Date(request.expiresAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}.`
          : ""}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button asChild size="sm">
          <Link to={`/admin-changes?request=${encodeURIComponent(request.requestId)}`}>
            View request
          </Link>
        </Button>
        <Button size="sm" variant="ghost" onClick={onDismiss}>
          Dismiss
        </Button>
      </div>
    </div>
  );
}

/**
 * The honesty badge of the Access policy: a setting that is stored but that nothing applies yet. It reads exactly "Not enforced yet" and
 * sits on the label of the setting wherever the setting is shown.
 */
export function NotEnforcedBadge() {
  return (
    <Badge tone="warning" data-testid="not-enforced-badge">
      <CircleSlash aria-hidden="true" />
      {NOT_ENFORCED_YET}
    </Badge>
  );
}

/** The one line of plain copy under a setting that is not enforced yet. @param {{ copy?: string | null }} props */
export function NotEnforcedLine({ copy }) {
  return (
    <p className="text-xs text-muted-foreground" data-testid="not-enforced-copy">
      {copy ?? NOT_ENFORCED_COPY}
    </p>
  );
}

/**
 * "Set by the platform": values the platform fixes for every organization (password rules, sign-in throttling). Read only, never an
 * input; each carries its reason.
 * @param {{ settings: Array<{ id: string, label: string, value: string, reason: string }> }} props
 */
export function PlatformSettingsBlock({ settings }) {
  if (!settings || settings.length === 0) return null;
  return (
    <section aria-labelledby="platform-settings-title" className="space-y-2">
      <h3 id="platform-settings-title" className="text-sm font-medium">
        Set by the platform
      </h3>
      <p className="text-xs text-muted-foreground">These cannot be changed per organization.</p>
      <dl className="divide-y divide-border rounded-md border border-border bg-card px-3">
        {settings.map((x) => (
          <div
            key={x.id}
            className="grid gap-1 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] sm:gap-4"
            data-platform-setting={x.id}
          >
            <dt className="min-w-0 text-sm font-medium">
              <Lock
                aria-hidden="true"
                className="mr-1.5 inline size-3.5 align-[-2px] text-muted-foreground"
              />
              {x.label}
            </dt>
            <dd className="min-w-0 text-sm">
              {x.value ? <span className="block">{x.value}</span> : null}
              {x.reason ? (
                <span className="block text-xs text-muted-foreground">{x.reason}</span>
              ) : null}
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
