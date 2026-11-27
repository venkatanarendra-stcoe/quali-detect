import { AppPageLayout } from "@qmentisai/ui";
import { ChevronLeft, Scale } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Button } from "@/components/ui/button.jsx";
import { EmptyState } from "@/components/states/empty-state.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { useWorkspaceList } from "@/features/workspaces/hooks/use-workspaces.js";
import { EffectiveTable } from "../components/effective-table.jsx";
import { PolicyEditor } from "../components/policy-editor.jsx";
import { Banner, InfoNote } from "../components/policy-bits.jsx";
import { VersionsPanel } from "../components/versions-panel.jsx";
import { FIELD_META, POLICY_MESSAGES } from "../constants/index.js";
import { RoleCombinationPanel } from "../components/role-combination-panel.jsx";
import { useEffectivePolicy, usePolicy } from "../hooks/use-policies.js";

const TABS = ["effective", "edit", "versions", "workspaces"];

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
        title="Approval policy is not turned on"
        description={POLICY_MESSAGES.moduleOff}
      />
    );
  return <QueryErrorState error={error} onRetry={onRetry} />;
}

function EffectiveTab() {
  const query = useEffectivePolicy(null);
  if (query.isPending) return <Loading label="Loading the effective policy…" />;
  if (query.isError) return <PolicyQueryState error={query.error} onRetry={query.refetch} />;
  const { data } = query;
  return (
    <div className="space-y-4">
      {data.clamped.length > 0 ? (
        <Banner title={POLICY_MESSAGES.clampedTitle}>
          {POLICY_MESSAGES.clampedBody} Affected:{" "}
          {data.clamped.map((f) => FIELD_META[f]?.label ?? f).join(", ")}.
        </Banner>
      ) : null}
      <EffectiveTable view={data} />
      <InfoNote>
        Each setting shows the value in effect and which layer it comes from. The platform floor can
        never be loosened; the organization can only make it stricter.
      </InfoNote>
    </div>
  );
}

function EditTab() {
  const query = usePolicy(null);
  const [warnings, setWarnings] = useState(null);
  if (query.isPending) return <Loading label="Loading the policy…" />;
  if (query.isError) return <PolicyQueryState error={query.error} onRetry={query.refetch} />;
  return (
    <>
      {query.data.clamped.length > 0 ? (
        <div className="mb-4">
          <Banner title={POLICY_MESSAGES.clampedTitle}>
            {POLICY_MESSAGES.clampedBody} Affected:{" "}
            {query.data.clamped.map((f) => FIELD_META[f]?.label ?? f).join(", ")}.
          </Banner>
        </div>
      ) : null}
      {warnings ? (
        <div className="mb-4 space-y-2">
          <RoleCombinationPanel
            roles={warnings.reviewApproveRoles}
            truncated={warnings.truncated}
            title="The rule is on, and some roles already combine review and approve"
          />
          <Button size="sm" variant="ghost" onClick={() => setWarnings(null)}>
            Dismiss
          </Button>
        </div>
      ) : null}
      <PolicyEditor
        key={query.data.version}
        view={query.data}
        onReload={() => query.refetch()}
        onWarnings={setWarnings}
      />
    </>
  );
}

function WorkspacesTab() {
  const query = useWorkspaceList({ pageSize: 100 });
  if (query.isPending) return <Loading label="Loading workspaces…" />;
  if (query.isError) return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  const items = query.data?.items ?? [];
  if (items.length === 0)
    return (
      <EmptyState
        title="No workspaces yet"
        description="Workspace overrides are set per workspace."
      />
    );
  return (
    <div className="space-y-3">
      <InfoNote>
        A workspace can make the policy stricter for itself and never weaker than the organization.
        Open a workspace to see or change its override.
      </InfoNote>
      <ul
        className="divide-y divide-border rounded-md border border-border bg-card"
        aria-label="Workspaces"
      >
        {items.map((w) => (
          <li key={w.id}>
            <Link
              to={`/workspaces/${w.id}/policies`}
              className="flex items-center justify-between gap-3 px-3 py-2 text-sm outline-none hover:bg-secondary focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span className="min-w-0 truncate font-medium">{w.name}</span>
              <span className="shrink-0 text-xs text-muted-foreground">Open policies</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * T-61 Approval policy and T-62 versions, with the workspace overrides list. Tabs live in the URL (`?tab=`). The editor tab exists only
 * for people who may change the policy; everyone with the view permission sees the effective table and the history. The backend decides
 * every write.
 */
export function ApprovalPolicyPage() {
  const can = useCan();
  const canManage = can("approval_policy.manage");
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab");
  const tab = TABS.includes(asked) && (asked !== "edit" || canManage) ? asked : "effective";
  const setTab = (next) => setParams(next === "effective" ? {} : { tab: next }, { replace: true });
  return (
    <AppPageLayout
      title="Approval and segregation of duties"
      description="How long exceptions may last, how much reviewers must write and whether decisions need a comment. Only stricter than the platform default."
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
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList className="overflow-x-auto">
          <TabsTrigger value="effective">Effective policy</TabsTrigger>
          {canManage ? <TabsTrigger value="edit">Edit</TabsTrigger> : null}
          <TabsTrigger value="versions">Versions</TabsTrigger>
          <TabsTrigger value="workspaces">Workspace overrides</TabsTrigger>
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
          <VersionsPanel />
        </TabsContent>
        <TabsContent value="workspaces">
          <WorkspacesTab />
        </TabsContent>
      </Tabs>
    </AppPageLayout>
  );
}
