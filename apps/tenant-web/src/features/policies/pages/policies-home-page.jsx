import { AppPageLayout } from "@qmentisai/ui";
import { ArrowRight, Scale } from "lucide-react";
import { Link } from "react-router";
import { Badge } from "@/components/ui/badge.jsx";
import { Button } from "@/components/ui/button.jsx";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card.jsx";
import { Skeleton } from "@/components/ui/skeleton.jsx";
import { POLICY_DOMAIN_CARDS } from "../constants/index.js";
import { useEffectivePolicy } from "../hooks/use-policies.js";

/** The live status line of a built card, from the explainer: how many settings differ from the platform floor (and, for Access, how many are not enforced). @param {{ domain: "approval" | "access" }} props */
function DomainStatus({ domain }) {
  const query = useEffectivePolicy(null, { domain });
  if (query.isPending) return <Skeleton className="h-5 w-40" />;
  if (query.isError)
    return query.error?.status === 404 ? (
      <Badge>Not turned on for this organization</Badge>
    ) : query.error?.status === 403 ? (
      <Badge>You cannot view this policy</Badge>
    ) : (
      <Badge tone="danger">Could not load</Badge>
    );
  const rows = query.data.rows.filter((r) => r.supported);
  const tightened = rows.filter((r) => r.source !== "floor").length;
  const notEnforced = rows.filter((r) => r.enforced === false).length;
  return (
    <div className="space-y-1 text-sm text-muted-foreground">
      <p>
        <Badge tone="success">Live</Badge>{" "}
        {tightened === 0
          ? "Every setting is at the platform default."
          : `${tightened} of ${rows.length} settings are stricter than the platform default.`}
      </p>
      {domain === "access" && notEnforced > 0 ? (
        <p data-testid="home-not-enforced">
          {notEnforced} {notEnforced === 1 ? "setting is" : "settings are"} saved but not enforced
          yet.
        </p>
      ) : null}
    </div>
  );
}

/**
 * T-60 Policies home: the four policy domains. Approval and segregation of duties and Access are built; Scan and Data and retention are
 * shown as "Not built yet", never hidden, so nobody assumes a rule exists that does not.
 */
export function PoliciesHomePage() {
  return (
    <AppPageLayout
      title="Policies"
      description="The rules that apply across your organization. A policy can only be made stricter by one administrator; loosening needs a second."
    >
      <ul className="grid gap-4 md:grid-cols-2" aria-label="Policy domains">
        {POLICY_DOMAIN_CARDS.map((domain) => (
          <li key={domain.id}>
            <Card className="h-full" data-domain={domain.id}>
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center gap-2">
                  <Scale aria-hidden="true" className="size-4 text-muted-foreground" />
                  {domain.title}
                  {domain.built ? null : <Badge>Not built yet</Badge>}
                </CardTitle>
                <CardDescription>{domain.description}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                {domain.built ? (
                  <>
                    <DomainStatus domain={domain.id} />
                    <Button asChild size="sm" variant="secondary">
                      <Link to={`/policies/${domain.id}`}>
                        Open
                        <ArrowRight aria-hidden="true" />
                      </Link>
                    </Button>
                  </>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    This policy is planned. No setting exists yet and nothing is enforced.
                  </p>
                )}
              </CardContent>
            </Card>
          </li>
        ))}
      </ul>
    </AppPageLayout>
  );
}
