import { adminChangesModule } from "./admin-changes/index.js";
import { auditLogsModule } from "./audit-logs/index.js";
import { integrationsModule } from "./integrations/index.js";
import { scmWebhooksModule } from "./scm-webhooks/index.js";
import { executionsModule } from "./executions/index.js";
import { findingsModule } from "./findings/index.js";
import { pipelinesModule } from "./pipelines/index.js";
import { repositoriesModule } from "./repositories/index.js";
import { reportingModule } from "./reporting/index.js";
import { groupsModule } from "./groups/index.js";
import { identityAdminModule } from "./identity-admin/index.js";
import { identityModule } from "./identity/index.js";
import { platformAuditLogsModule } from "./platform-audit-logs/index.js";
import { policiesModule } from "./policies/index.js";
import { platformIdentityModule } from "./platform-identity/index.js";
import { platformTenantsModule } from "./platform-tenants/index.js";
import { roleAssignmentsModule } from "./role-assignments/index.js";
import { rolesModule } from "./roles/index.js";
import { systemModule } from "./system/index.js";
import { tenantAiSettingsModule } from "./tenant-ai-settings/index.js";
import { userPreferencesModule } from "./user-preferences/index.js";
import { usersModule } from "./users/index.js";
import { workspaceMembersModule } from "./workspace-members/index.js";
import { workspacesModule } from "./workspaces/index.js";

/** Modules registered by the application, in registration order. Add new domain modules here. */
export const modules = [
  systemModule,
  identityModule,
  platformIdentityModule,
  platformTenantsModule,
  usersModule,
  identityAdminModule,
  groupsModule,
  rolesModule,
  roleAssignmentsModule,
  workspacesModule,
  workspaceMembersModule,
  auditLogsModule,
  platformAuditLogsModule,
  integrationsModule,
  scmWebhooksModule,
  repositoriesModule,
  pipelinesModule,
  executionsModule,
  userPreferencesModule,
  tenantAiSettingsModule,
  findingsModule,
  reportingModule,
  adminChangesModule,
  policiesModule,
];
