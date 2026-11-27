import { MoreHorizontal } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { ConfirmDialog } from "@/components/common/confirm-dialog.jsx";
import { Button } from "@/components/ui/button.jsx";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu.jsx";
import { MESSAGES } from "@/features/admin-changes/constants/index.js";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";
import { useSession } from "@/features/auth/hooks/use-session.js";
import {
  useRemoveUser,
  useResendInvitation,
  useRevokeInvitation,
  useSetUserStatus,
} from "../hooks/use-users.js";
import { OneTimeLinkDialog } from "./invite-user-dialog.jsx";

const NO_PERMISSION = "You do not have permission to manage users.";

function Item({ children, reason, onSelect, destructive }) {
  return (
    <DropdownMenuItem
      disabled={Boolean(reason)}
      onSelect={onSelect}
      className={destructive && !reason ? "text-status-danger" : undefined}
    >
      <span className="flex flex-col">
        <span>{children}</span>
        {reason ? <span className="text-xs text-muted-foreground">{reason}</span> : null}
      </span>
    </DropdownMenuItem>
  );
}

/**
 * The row menu of T-09 and the header menu of T-10: resend or revoke an invitation, suspend or reactivate, remove. Items the viewer
 * cannot use stay visible and disabled with the reason; the API enforces every rule and its refusals (last administrator) are
 * shown in the dialog in the wording of SCREENS 5. `onRemoved` runs after a removal (the detail page leaves the screen).
 * @param {{ user: any, onRemoved?: () => void, label?: string }} props
 */
export function UserActions({ user, onRemoved, label }) {
  const can = useCan();
  const { me } = useSession();
  const [dialog, setDialog] = useState(null);
  const setStatus = useSetUserStatus();
  const remove = useRemoveUser();
  const revokeInvite = useRevokeInvitation();
  const resend = useResendInvitation();
  const name = user.name ?? user.email;
  const manage = can("user.manage");
  const self = me?.user?.id === user.userId;
  const base = manage ? null : NO_PERMISSION;
  const selfReason = base ?? (self ? MESSAGES.ownAccount : null);
  const invited = user.status === "invited";

  const closeDialog = () => {
    setDialog(null);
    setStatus.reset();
    remove.reset();
    revokeInvite.reset();
  };
  const reactivate = () =>
    setStatus.mutate(
      { userId: user.userId, status: "active" },
      {
        onSuccess: () => toast.success(`${name} reactivated`),
        onError: (e) =>
          toast.error("Could not reactivate", {
            description: describeRefusal(e, { context: "user" }),
          }),
      },
    );
  const doResend = () =>
    resend.mutate(user.userId, {
      onError: (e) =>
        toast.error("Could not create a new link", { description: describeRefusal(e) }),
    });

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon"
            aria-label={label ?? `Actions for ${name}`}
            aria-haspopup="menu"
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-60">
          {invited ? (
            <>
              <Item reason={base} onSelect={doResend}>
                Resend link
              </Item>
              {user.invitation?.status === "pending" || user.invitation?.status === "expired" ? (
                <Item reason={base} onSelect={() => setDialog("revoke-invite")}>
                  Revoke link
                </Item>
              ) : null}
              <DropdownMenuSeparator />
            </>
          ) : null}
          {user.status === "suspended" ? (
            <Item reason={selfReason} onSelect={reactivate}>
              Reactivate
            </Item>
          ) : null}
          {user.status === "active" ? (
            <Item reason={selfReason} onSelect={() => setDialog("suspend")}>
              Suspend
            </Item>
          ) : null}
          <Item destructive reason={selfReason} onSelect={() => setDialog("remove")}>
            Remove from organization
          </Item>
        </DropdownMenuContent>
      </DropdownMenu>

      <ConfirmDialog
        open={dialog === "suspend"}
        onOpenChange={(open) => !open && closeDialog()}
        title={`Suspend ${name}?`}
        description="They cannot use this organization until they are reactivated. Their sessions in this organization end now and any pending setup link stops working; reactivating does not bring a link back. Their sessions in other organizations are not affected."
        confirmLabel="Suspend"
        destructive
        pending={setStatus.isPending}
        errorText={
          setStatus.error ? describeRefusal(setStatus.error, { context: "user" }) : undefined
        }
        error={setStatus.error}
        onConfirm={() =>
          setStatus.mutate(
            { userId: user.userId, status: "suspended" },
            {
              onSuccess: () => {
                toast.success(`${name} suspended`);
                closeDialog();
              },
            },
          )
        }
      />
      <ConfirmDialog
        open={dialog === "remove"}
        onOpenChange={(open) => !open && closeDialog()}
        title={`Remove ${name}?`}
        description="They lose all access to this organization, their sessions in it end now and any pending setup link stops working. Their account in other organizations is not affected."
        confirmLabel="Remove"
        confirmText={user.email}
        destructive
        pending={remove.isPending}
        errorText={remove.error ? describeRefusal(remove.error, { context: "user" }) : undefined}
        error={remove.error}
        onConfirm={() =>
          remove.mutate(user.userId, {
            onSuccess: () => {
              toast.success(`${name} removed`);
              closeDialog();
              onRemoved?.();
            },
          })
        }
      />
      <ConfirmDialog
        open={dialog === "revoke-invite"}
        onOpenChange={(open) => !open && closeDialog()}
        title="Revoke this link?"
        description={`The setup link of ${user.email} stops working. The invitation stays; use Resend link to issue a new one.`}
        confirmLabel="Revoke link"
        destructive
        pending={revokeInvite.isPending}
        errorText={revokeInvite.error ? describeRefusal(revokeInvite.error) : undefined}
        error={revokeInvite.error}
        onConfirm={() =>
          revokeInvite.mutate(user.userId, {
            onSuccess: () => {
              toast.success("Link revoked");
              closeDialog();
            },
          })
        }
      />
      <OneTimeLinkDialog
        open={Boolean(resend.data)}
        link={resend.data?.invitation}
        person={user.email}
        heading="New invitation link"
        onClose={() => resend.reset()}
      />
    </>
  );
}
