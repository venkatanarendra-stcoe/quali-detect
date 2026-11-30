import { AuditLogsPage } from "@/features/audit/index.js";
import { GroupsPage } from "@/features/groups/index.js";
import {
  AccessPolicyPage,
  ApprovalPolicyPage,
  PoliciesHomePage,
  WorkspacePoliciesPage,
} from "@/features/policies/index.js";
import { RoleEditorPage, RolesPage } from "@/features/roles/index.js";
import { UserDetailPage, UsersPage } from "@/features/users/index.js";
import { ExecutionDetailPage, ExecutionsPage } from "@/features/executions/index.js";
import {
  ApprovalsPage,
  FindingDetailPage,
  FindingsPage,
  RemediationPage,
  ReviewsPage,
} from "@/features/findings/index.js";
import {
  QualityPage,
  RemediationPerformancePage,
  ReportsPage,
  ScanActivityPage,
  TrendsPage,
} from "@/features/reporting/index.js";
import {
  GitHubCallbackPage,
  GitHubSetupPage,
  IntegrationDetailPage,
  IntegrationsCatalogPage,
  WorkspaceIntegrationsPage,
} from "@/features/integrations/index.js";
import { OrganizationSettingsPage } from "@/features/organization/pages/organization-settings-page.jsx";
import { OverviewPage } from "@/features/organization/pages/overview-page.jsx";
import { PlannedModulePage } from "@/features/placeholders/pages/planned-module-page.jsx";
import {
  PipelineDetailPage,
  PipelineWizardPage,
  PipelinesPage,
} from "@/features/pipelines/index.js";
import {
  ConnectRepositoryPage,
  RepositoriesPage,
  RepositoryDetailPage,
} from "@/features/repositories/index.js";
import {
  CreateWorkspacePage,
  WorkspaceDashboardPage,
  WorkspaceMembersPage,
  WorkspaceSettingsPage,
  WorkspacesPage,
} from "@/features/workspaces/index.js";

const planned = (title, description) => (
  <PlannedModulePage title={title} description={description} />
);

/**
 * Route table = the single list of pages that exist. Navigation consults `isRouteAvailable(itemId)`, so a nav item can
 * only appear when its route is registered here (and its module is `implemented` and the user is permitted).
 * `scope`: "tenant" | "anyWorkspace" for organization routes; workspace routes are checked in the URL's workspace.
 */
export const ORG_ROUTES = [
  {
    itemId: "overview",
    path: "overview",
    permission: "dashboard.view",
    scope: "tenant",
    element: <OverviewPage />,
  },
  {
    itemId: "workspaces",
    path: "workspaces",
    permission: "workspace.view",
    scope: "anyWorkspace",
    element: <WorkspacesPage />,
  },
  {
    path: "workspaces/new",
    permission: "workspace.create",
    scope: "tenant",
    element: <CreateWorkspacePage />,
  },
  {
    itemId: "users",
    path: "users",
    permission: "user.view",
    scope: "tenant",
    element: <UsersPage />,
  },
  {
    path: "users/:userId",
    permission: "user.view",
    scope: "tenant",
    element: <UserDetailPage />,
  },
  {
    path: "groups",
    permission: "group.view",
    scope: "tenant",
    element: <GroupsPage />,
  },
  {
    path: "groups/:groupId",
    permission: "group.view",
    scope: "tenant",
    element: <GroupsPage />,
  },
  {
    itemId: "integrations",
    path: "integrations",
    permission: "integration.view",
    scope: "tenant",
    element: <IntegrationsCatalogPage />,
  },
  {
    path: "integrations/github",
    permission: "integration.view",
    scope: "tenant",
    element: <IntegrationDetailPage />,
  },
  {
    path: "integrations/github/setup",
    permission: "workspace_integration.manage",
    scope: "anyWorkspace",
    element: <GitHubSetupPage />,
  },
  {
    path: "integrations/github/callback",
    permission: "workspace_integration.manage",
    scope: "anyWorkspace",
    element: <GitHubCallbackPage />,
  },
  {
    itemId: "roles",
    path: "roles",
    permission: "role.view",
    scope: "tenant",
    element: <RolesPage />,
  },
  {
    path: "roles/new",
    permission: "role.manage",
    scope: "tenant",
    element: <RoleEditorPage />,
  },
  {
    path: "roles/:roleId",
    permission: "role.view",
    scope: "tenant",
    element: <RoleEditorPage />,
  },
  {
    itemId: "tenant-policies",
    path: "policies",
    permission: "tenant_policy.view",
    scope: "tenant",
    element: <PoliciesHomePage />,
  },
  {
    path: "policies/approval",
    permission: "tenant_policy.view",
    scope: "tenant",
    element: <ApprovalPolicyPage />,
  },
  {
    path: "policies/access",
    permission: "tenant_policy.view",
    scope: "tenant",
    element: <AccessPolicyPage />,
  },
  {
    itemId: "settings",
    path: "settings",
    permission: "tenant_settings.view",
    scope: "tenant",
    element: <OrganizationSettingsPage />,
  },
  {
    itemId: "audit-logs",
    path: "audit-logs",
    permission: "audit_log.view_all",
    scope: "tenant",
    element: <AuditLogsPage />,
  },
];

/** Pages under `/workspaces/:workspaceId/`. */
export const WORKSPACE_ROUTES = [
  {
    itemId: "dashboard",
    path: "dashboard",
    permission: "workspace.view",
    element: <WorkspaceDashboardPage />,
  },
  // The four analysis screens (T-46 to T-49) open from the dashboard tiles; they are not sidebar items (reporting SPEC D-2).
  {
    path: "dashboard/trends",
    permission: "finding.view",
    element: <TrendsPage />,
  },
  {
    path: "dashboard/remediation",
    permission: "finding.view",
    element: <RemediationPerformancePage />,
  },
  {
    path: "dashboard/scan-activity",
    permission: "execution.view",
    element: <ScanActivityPage />,
  },
  {
    path: "dashboard/quality",
    permission: "security_review.view",
    element: <QualityPage />,
  },
  {
    itemId: "reports",
    path: "reports",
    permission: "report.view",
    element: <ReportsPage />,
  },
  {
    itemId: "repositories",
    path: "repositories",
    permission: "repository.view",
    element: <RepositoriesPage />,
  },
  {
    path: "repositories/connect",
    permission: "repository.connect",
    element: <ConnectRepositoryPage />,
  },
  {
    path: "repositories/:repositoryId",
    permission: "repository.view",
    element: <RepositoryDetailPage />,
  },
  {
    itemId: "pipelines",
    path: "pipelines",
    permission: "pipeline.view",
    element: <PipelinesPage />,
  },
  {
    path: "pipelines/new",
    permission: "pipeline.manage",
    element: <PipelineWizardPage mode="create" />,
  },
  {
    path: "pipelines/:pipelineId",
    permission: "pipeline.view",
    element: <PipelineDetailPage />,
  },
  {
    path: "pipelines/:pipelineId/edit",
    permission: "pipeline.manage",
    element: <PipelineWizardPage mode="edit" />,
  },
  {
    itemId: "executions",
    path: "executions",
    permission: "execution.view",
    element: <ExecutionsPage />,
  },
  {
    path: "executions/:executionId",
    permission: "execution.view",
    element: <ExecutionDetailPage />,
  },
  {
    itemId: "findings",
    path: "findings",
    permission: "finding.view",
    element: <FindingsPage />,
  },
  {
    path: "findings/:findingId",
    permission: "finding.view",
    element: <FindingDetailPage />,
  },
  {
    itemId: "security-reviews",
    path: "reviews",
    permission: "security_review.view",
    element: <ReviewsPage />,
  },
  {
    itemId: "approvals",
    path: "approvals",
    permission: "approval.view",
    element: <ApprovalsPage />,
  },
  {
    itemId: "remediation",
    path: "remediation",
    permission: "remediation.view",
    element: <RemediationPage />,
  },
  {
    itemId: "policies",
    path: "policies",
    permission: "policy.view",
    element: <WorkspacePoliciesPage />,
  },
  {
    itemId: "members",
    path: "members",
    permission: "workspace.view",
    element: <WorkspaceMembersPage />,
  },
  {
    itemId: "workspace-roles",
    path: "roles",
    permission: "workspace.view_roles",
    element: planned("Roles & permissions", "Workspace role views are planned."),
  },
  {
    itemId: "activity",
    path: "activity",
    permission: "workspace.view_activity",
    element: planned("Activity", "The workspace activity feed is planned."),
  },
  {
    itemId: "workspace-settings",
    path: "settings",
    permission: "workspace.update",
    element: <WorkspaceSettingsPage />,
  },
  {
    itemId: "workspace-integrations",
    path: "integrations",
    permission: "workspace_integration.view",
    element: <WorkspaceIntegrationsPage />,
  },
];

// "account" and "my-settings" are registered outside the guarded tables (own pages, no permission) in router.jsx;
// "notifications" is an action item (opens the drawer), it has no route.
const AVAILABLE = new Set(
  [...ORG_ROUTES, ...WORKSPACE_ROUTES]
    .map((r) => r.itemId)
    .filter(Boolean)
    .concat("account", "my-settings", "notifications"),
);

/** Whether a page is registered for the navigation item. @param {string} itemId */
export const isRouteAvailable = (itemId) => AVAILABLE.has(itemId);

/** URL segment of a workspace section -> navigation item id (for keeping the section when switching workspaces). */
export const SECTION_ITEM = Object.freeze(
  Object.fromEntries(WORKSPACE_ROUTES.filter((r) => r.itemId).map((r) => [r.path, r.itemId])),
);
