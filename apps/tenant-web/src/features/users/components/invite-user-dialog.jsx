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
import { useInviteUser } from "../hooks/use-users.js";
import { inviteSchema } from "../schemas/user-schemas.js";
import { OneTimeLinkView } from "./one-time-link-view.jsx";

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
  const submit = handleSubmit((values) => invite.mutate(values));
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
