import { AppPageLayout } from "@qmentisai/ui";
import { History } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { StatusChip } from "@/components/common/status-chip.jsx";
import { QueryErrorState } from "@/components/states/error-state.jsx";
import { LoadingState } from "@/components/states/loading-state.jsx";
import { Button } from "@/components/ui/button.jsx";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs.jsx";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { InviteBadge, PrivilegedMark } from "../components/bits.jsx";
import {
  AccessTab,
  EffectiveTab,
  OverviewTab,
  SessionsTab,
} from "../components/user-detail-tabs.jsx";
import { UserActions } from "../components/user-actions.jsx";
import { useUser } from "../hooks/use-users.js";

/**
 * T-10 User detail. An unknown id, another organization's id and an id without access render the same 404 (the API answers
 * identically); a missing permission is the 403 page. Effective permissions are fetched only when their tab is opened (audited read).
 */
export function UserDetailPage() {
  const { userId } = useParams();
  const navigate = useNavigate();
  const can = useCan();
  const query = useUser(userId);
  const [tab, setTab] = useState("overview");

  if (query.isPending)
    return (
      <AppPageLayout title="User">
        <LoadingState label="Loading user" rows={4} />
      </AppPageLayout>
    );
  if (query.isError) return <QueryErrorState error={query.error} onRetry={query.refetch} />;
  const user = query.data;
  const name = user.name ?? user.email;

  return (
    <AppPageLayout
      title={
        <span className="flex flex-wrap items-center gap-2">
          <span className="min-w-0 break-words">{name}</span>
          <StatusChip status={user.status} />
          <InviteBadge user={user} />
          {user.holdsPrivilegedAccess ? <PrivilegedMark /> : null}
        </span>
      }
      description={user.name ? user.email : "Invited. The name appears after the person accepts."}
      breadcrumb={
        <nav aria-label="Breadcrumb">
          <Link to="/users" className="text-muted-foreground underline-offset-2 hover:underline">
            Users
          </Link>
        </nav>
      }
      actions={
        <>
          {can("audit_log.view_all") ? (
            <Button asChild variant="ghost">
              <Link to={`/audit-logs?actor=${user.userId}`}>
                <History aria-hidden="true" />
                Activity
              </Link>
            </Button>
          ) : null}
          <UserActions
            user={user}
            label={`Actions for ${name}`}
            onRemoved={() => navigate("/users")}
          />
        </>
      }
    >
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList aria-label="User sections" className="overflow-x-auto">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="access">Access</TabsTrigger>
          <TabsTrigger value="effective">Effective permissions</TabsTrigger>
          <TabsTrigger value="sessions">Sessions</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">
          <OverviewTab user={user} />
        </TabsContent>
        <TabsContent value="access">
          <AccessTab user={user} />
        </TabsContent>
        <TabsContent value="effective">
          {tab === "effective" ? <EffectiveTab user={user} /> : null}
        </TabsContent>
        <TabsContent value="sessions">
          <SessionsTab user={user} />
        </TabsContent>
      </Tabs>
    </AppPageLayout>
  );
}
