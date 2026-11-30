import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Button } from "@/components/ui/button.jsx";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import { useAccessPolicyLimits, useInviteUser } from "../hooks/use-users.js";
import { inviteSchema } from "../schemas/user-schemas.js";
import { OneTimeLinkView } from "./one-time-link-view.jsx";

/** Plain refusal of an address outside the allowed domains (the server never lists them; the dialog above the field does). */
export const DOMAIN_REFUSED =
  "This address is not at a domain your organization allows. The allowed domains are listed above.";

/**
 * The link dialog of T-52, reused by "Resend invitation": shows the one-time link held by the caller's mutation result and asks for
 * confirmation before closing when it was not copied. `onClose` MUST reset the mutation so the link is dropped.
 * @param {{ open: boolean, link: any, person?: string, heading?: string, onClose: () => void }} props
 */
export function OneTimeLinkDialog({ open, link, person, heading, onClose }) {
  const [confirmClose, setConfirmClose] = useState(false);
  const [copied, setCopied] = useState(false);
  const close = () => {
    setConfirmClose(false);
    setCopied(false);
    onClose();
  };
  return (
    <Dialog
      open={open && Boolean(link)}
      onOpenChange={(next) => {
        if (next) return;
        // closing by Escape or the X: ask first when the link was not copied (it is not recoverable)
        if (copied) close();
        else setConfirmClose(true);
      }}
    >
      <DialogContent aria-describedby={undefined} onInteractOutside={(e) => e.preventDefault()}>
        {link ? (
          <OneTimeLinkView
            heading={heading}
            link={link}
            person={person}
            onDone={close}
            copied={copied}
            setCopied={setCopied}
            confirmClose={confirmClose}
            onCancelClose={() => setConfirmClose(false)}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

/**
 * T-11 Invite user. Work email and full name only: no role, no workspace, no email checkbox (an invitation is inert). `POST /users`
 * is not replayed by the idempotency store, so no key is sent. The result opens T-52 in the same dialog.
 */
export function InviteUserDialog({ open, onOpenChange }) {
  const invite = useInviteUser();
  // the effective Access policy (usability only: the server enforces and answers 409 EMAIL_DOMAIN_NOT_ALLOWED)
  const limits = useAccessPolicyLimits({ enabled: open });
  const domains = limits.inviteAllowedEmailDomains;
  const form = useForm({
    resolver: zodResolver(inviteSchema),
    defaultValues: { email: "", name: "" },
  });
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = form;

  const close = () => {
    invite.reset(); // drops the link from the mutation result
    form.reset();
    onOpenChange(false);
  };
  const result = invite.data;
  const submit = handleSubmit((values) => {
    const domain = values.email.split("@").pop()?.toLowerCase();
    if (domains.length > 0 && !domains.includes(domain)) {
      form.setError("email", { type: "domain", message: DOMAIN_REFUSED });
      return;
    }
    invite.mutate(values);
  });
  const errorText = invite.error ? describeRefusal(invite.error, { context: "invite" }) : null;

  if (result?.invitation)
    return (
      <OneTimeLinkDialog
        open={open}
        link={result.invitation}
        person={result.user?.email}
        onClose={close}
      />
    );

  if (result && !result.invitation)
    return (
      <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Invitation recorded</DialogTitle>
            <DialogDescription>
              {result.user?.email} was added as an invited member. One-time setup links are not
              turned on for this organization, so no link was created. They can accept the
              invitation after signing in with an account that uses this email.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button onClick={close}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    );

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>Invite user</DialogTitle>
            <DialogDescription>
              The person has no access until you assign roles after they accept.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            {domains.length > 0 ? (
              <p
                className="rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm"
                data-testid="invite-allowed-domains"
              >
                Your organization only invites people at:{" "}
                <span className="font-mono text-xs">{domains.join(", ")}</span>
              </p>
            ) : null}
            {limits.invitationAcceptWithinDays || limits.credentialLinkTtlHours ? (
              <p className="text-xs text-muted-foreground" data-testid="invite-terms">
                {limits.invitationAcceptWithinDays
                  ? `An invitation lapses if it is not accepted within ${limits.invitationAcceptWithinDays} ${limits.invitationAcceptWithinDays === 1 ? "day" : "days"}. `
                  : ""}
                {limits.credentialLinkTtlHours
                  ? `The one-time link is valid for ${limits.credentialLinkTtlHours} ${limits.credentialLinkTtlHours === 1 ? "hour" : "hours"}.`
                  : ""}
              </p>
            ) : null}
            <div className="space-y-1.5">
              <Label htmlFor="invite-email">Work email</Label>
              <Input
                id="invite-email"
                type="email"
                autoComplete="off"
                aria-invalid={Boolean(errors.email)}
                aria-describedby={errors.email ? "invite-email-error" : undefined}
                {...register("email")}
              />
              {errors.email ? (
                <p id="invite-email-error" className="text-xs text-status-danger">
                  {errors.email.message}
                </p>
              ) : null}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="invite-name">Full name</Label>
              <Input
                id="invite-name"
                autoComplete="off"
                aria-invalid={Boolean(errors.name)}
                aria-describedby={errors.name ? "invite-name-error" : undefined}
                {...register("name")}
              />
              {errors.name ? (
                <p id="invite-name-error" className="text-xs text-status-danger">
                  {errors.name.message}
                </p>
              ) : null}
            </div>
            {errorText ? (
              <p role="alert" className="text-sm text-status-danger">
                {errorText}
                {invite.error?.correlationId ? (
                  <span className="mt-1 block text-xs text-subtle-foreground">
                    Reference <span className="font-mono">{invite.error.correlationId}</span>
                  </span>
                ) : null}
              </p>
            ) : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={invite.isPending}>
              {invite.isPending ? "Creating…" : "Create invitation"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
