import { AppPageLayout } from "@qmentisai/ui";
import { Scale } from "lucide-react";
import { useParams, useSearchParams } from "react-router";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs.jsx";
import { useActiveWorkspace, useCan } from "@/features/authorization/hooks/use-permissions.js";
import { EffectiveTable } from "../components/effective-table.jsx";
import { Banner, InfoNote } from "../components/policy-bits.jsx";
import { PolicyEditor } from "../components/policy-editor.jsx";
import { VersionsPanel } from "../components/versions-panel.jsx";
import { FIELD_META, POLICY_MESSAGES } from "../constants/index.js";
import { useEffectivePolicy, usePolicy } from "../hooks/use-policies.js";

function Loading({ label }) {
  return (
    <div role="status" aria-busy="true" className="space-y-3">
      <span className="sr-only">{label}</span>
      {[0, 1, 2, 3].map((i) => (
        <Skeleton key={i} className="h-14 w-full" />
      ))}
    </div>
  );
}

function ModuleOff() {
  return (
    <EmptyState
      icon={Scale}
      title="Approval policy is not turned on"
      description={POLICY_MESSAGES.moduleOff}
    />
  );
}

/** The override editor: the override routes answer 404 while workspace overrides are off, then the effective table still tells the truth. */
function OverrideTab({ workspaceId, canManage }) {
  const query = usePolicy(workspaceId);
  if (query.isPending) return <Loading label="Loading the workspace override…" />;
  if (query.isError) {
    if (query.error?.status === 404) return <InfoNote>{POLICY_MESSAGES.overridesOff}</InfoNote>;
    return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  }
  if (!canManage)
    return (
      <InfoNote>
        Only an administrator of the organization can change a workspace override. The effective
        policy tab shows what applies here.
      </InfoNote>
    );
  return (
    <PolicyEditor
      key={`${workspaceId}-${query.data.version}`}
      view={query.data}
      workspaceId={workspaceId}
      onReload={() => query.refetch()}
    />
  );
}

/**
 * T-63 Workspace policy: the effective Approval policy of this workspace (read for `policy.view` holders) and, for holders of the
 * organization key that changes policy, the override editor (stricter than the organization only). Replaces the "planned" placeholder
 * of the workspace Policies item.
 */
export function WorkspacePoliciesPage() {
  const { workspaceId } = useParams();
  const can = useCan();
  const canManage = can("approval_policy.manage");
  const workspace = useActiveWorkspace();
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab");
  const tab = ["effective", "override", "versions"].includes(asked) ? asked : "effective";
  const setTab = (next) => setParams(next === "effective" ? {} : { tab: next }, { replace: true });
  const effective = useEffectivePolicy(workspaceId);
  return (
    <AppPageLayout
      title="Policies"
      description={`Approval and segregation of duties${workspace?.name ? ` in ${workspace.name}` : ""}. A workspace can be stricter than the organization, never weaker.`}
    >
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="overflow-x-auto">
          <TabsTrigger value="effective">Effective policy</TabsTrigger>
          <TabsTrigger value="override">
            {canManage ? "Override" : "Override (read only)"}
          </TabsTrigger>
          <TabsTrigger value="versions">Override versions</TabsTrigger>
        </TabsList>
        <TabsContent value="effective">
          {effective.isPending ? (
            <Loading label="Loading the effective policy…" />
          ) : effective.isError ? (
            effective.error?.status === 404 ? (
              <ModuleOff />
            ) : (
              <QueryErrorState error={effective.error} onRetry={effective.refetch} />
            )
          ) : (
            <div className="space-y-4">
              {effective.data.clamped.length > 0 ? (
                <Banner title={POLICY_MESSAGES.clampedTitle}>
                  {POLICY_MESSAGES.clampedBody} Affected:{" "}
                  {effective.data.clamped.map((f) => FIELD_META[f]?.label ?? f).join(", ")}.
                </Banner>
              ) : null}
              <EffectiveTable view={effective.data} showWorkspace />
            </div>
          )}
        </TabsContent>
        <TabsContent value="override">
          <OverrideTab workspaceId={workspaceId} canManage={canManage} />
        </TabsContent>
        <TabsContent value="versions">
          <VersionsPanel workspaceId={workspaceId} />
        </TabsContent>
      </Tabs>
    </AppPageLayout>
  );
}
