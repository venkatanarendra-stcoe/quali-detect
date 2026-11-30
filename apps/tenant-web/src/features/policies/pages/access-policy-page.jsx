import { AppPageLayout } from "@qmentisai/ui";
import { ChevronLeft, Scale } from "lucide-react";
import { Link, useSearchParams } from "react-router";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs.jsx";
import { useHoldsTenantKey } from "@/features/admin-changes/hooks/use-holds-key.js";
import { EffectiveTable } from "../components/effective-table.jsx";
import { PolicyEditor } from "../components/policy-editor.jsx";
import { Banner, InfoNote, PlatformSettingsBlock } from "../components/policy-bits.jsx";
import { VersionsPanel } from "../components/versions-panel.jsx";
import { BOUNDARY_NOTE, FIELD_META, POLICY_MESSAGES } from "../constants/index.js";
import { useEffectivePolicy, usePolicy } from "../hooks/use-policies.js";

const DOMAIN = "access";
const TABS = ["effective", "edit", "versions"];

function Loading({ label }) {
  return (
    <div role="status" aria-busy="true" className="space-y-3">
      <span className="sr-only">{label}</span>
      <Skeleton className="h-10 w-full" />
      {[0, 1, 2, 3].map((i) => (
        <Skeleton key={i} className="h-14 w-full" />
      ))}
    </div>
  );
}

/** A 404 of the policy is "the module is not turned on"; any other failure is the usual error state. */
function PolicyQueryState({ error, onRetry }) {
  if (error?.status === 404)
    return (
      <EmptyState
        icon={Scale}
        title="Access policy is not turned on"
        description={POLICY_MESSAGES.moduleOffAccess}
      />
    );
  return <QueryErrorState error={error} onRetry={onRetry} />;
}

const labels = (fields) => fields.map((f) => FIELD_META[f]?.label ?? f).join(", ");

function EffectiveTab() {
  const query = useEffectivePolicy(null, { domain: DOMAIN });
  if (query.isPending) return <Loading label="Loading the effective Access policy…" />;
  if (query.isError) return <PolicyQueryState error={query.error} onRetry={query.refetch} />;
  const { data } = query;
  return (
    <div className="space-y-5">
      {data.clamped.length > 0 ? (
        <Banner title={POLICY_MESSAGES.clampedTitle}>
          {POLICY_MESSAGES.clampedBody} Affected: {labels(data.clamped)}.
        </Banner>
      ) : null}
      <EffectiveTable view={data} />
      <InfoNote>
        Each setting shows the value in effect and which layer it comes from. The platform floor can
        never be loosened; the organization can only make it stricter. A setting marked “Not
        enforced yet” is saved but nothing applies it.
      </InfoNote>
      <PlatformSettingsBlock settings={data.platformSettings} />
    </div>
  );
}

function EditTab() {
  const query = usePolicy(null, { domain: DOMAIN });
  if (query.isPending) return <Loading label="Loading the Access policy…" />;
  if (query.isError) return <PolicyQueryState error={query.error} onRetry={query.refetch} />;
  return (
    <div className="space-y-5">
      {query.data.clamped.length > 0 ? (
        <Banner title={POLICY_MESSAGES.clampedTitle}>
          {POLICY_MESSAGES.clampedBody} Affected: {labels(query.data.clamped)}.
        </Banner>
      ) : null}
      <PolicyEditor key={query.data.version} view={query.data} onReload={() => query.refetch()} />
      <PlatformSettingsBlock settings={query.data.platformSettings} />
    </div>
  );
}

/**
 * The Access policy (docs AS_BUILT_P4B.md): who can be invited, how long invitations and links last and how long privileged access
 * may last. The same three tabs as Approval without workspace overrides (`?tab=effective|edit|versions`). The Edit tab exists only for
 * people who may change the policy; everyone with the view permission sees the effective table and the history. The backend decides
 * every write. Settings nothing applies yet are marked "Not enforced yet" everywhere they appear.
 */
export function AccessPolicyPage() {
  // `access_policy.manage` joins the shared catalogue with the Access backend; until then the central `can()` refuses it, so the
  // permission set of `GET /me` is read by string (usability only; the API enforces)
  const canManage = useHoldsTenantKey("access_policy.manage");
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab");
  const tab = TABS.includes(asked) && (asked !== "edit" || canManage) ? asked : "effective";
  const setTab = (next) => setParams(next === "effective" ? {} : { tab: next }, { replace: true });
  return (
    <AppPageLayout
      title="Access policy"
      description="Who can be invited, how long invitations and links last and how long privileged access may last. Only stricter than the platform default."
      breadcrumb={
        <Link
          to="/policies"
          className="inline-flex items-center gap-1 text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ChevronLeft aria-hidden="true" className="size-4" />
          Policies
        </Link>
      }
    >
      <p className="mb-4 text-sm text-muted-foreground" data-testid="access-boundary">
        {BOUNDARY_NOTE}
      </p>
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="overflow-x-auto">
          <TabsTrigger value="effective">Effective policy</TabsTrigger>
          {canManage ? <TabsTrigger value="edit">Edit</TabsTrigger> : null}
          <TabsTrigger value="versions">Versions</TabsTrigger>
        </TabsList>
        <TabsContent value="effective">
          <EffectiveTab />
        </TabsContent>
        {canManage ? (
          <TabsContent value="edit">
            <EditTab />
          </TabsContent>
        ) : null}
        <TabsContent value="versions">
          <VersionsPanel domain={DOMAIN} />
        </TabsContent>
      </Tabs>
    </AppPageLayout>
  );
}
