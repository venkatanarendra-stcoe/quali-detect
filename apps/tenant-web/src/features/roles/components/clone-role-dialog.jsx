import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { useNavigate } from "react-router";
import { toast } from "sonner";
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
import { ROLE_CODES } from "../constants/index.js";
import { useCloneRole } from "../hooks/use-roles.js";
import { cloneFormSchema } from "../schemas/role-schemas.js";
import { describeRoleError } from "./role-bits.jsx";

/**
 * Clone a built-in or custom role into a new custom role (T-15). The copy takes the permissions of that moment and is not linked to the
 * source. A caller who cannot grant every key is refused with the names of the missing keys (nothing is dropped silently).
 * @param {{ role: any, open: boolean, onOpenChange: (open: boolean) => void }} props
 */
export function CloneRoleDialog({ role, open, onOpenChange }) {
  const navigate = useNavigate();
  const clone = useCloneRole();
  const form = useForm({
    resolver: zodResolver(cloneFormSchema),
    values: { name: role ? `Copy of ${role.name}`.slice(0, 64) : "" },
  });
  const errors = form.formState.errors;
  const close = () => {
    clone.reset();
    form.reset();
    onOpenChange(false);
  };
  const submit = form.handleSubmit((values) => {
    clone.mutate(
      { roleId: role.id, name: values.name },
      {
        onSuccess: (created) => {
          toast.success(`${created.name} created`, {
            description: `Copied from ${role.name}; it will not stay linked.`,
          });
          close();
          navigate(`/roles/${created.id}`);
        },
        onError: (error) => {
          if (error?.code === ROLE_CODES.nameTaken || error?.code === ROLE_CODES.nameReserved)
            form.setError("name", { message: describeRoleError(error) });
        },
      },
    );
  });
  const nameError = errors.name?.message;
  const shownError =
    clone.error &&
    clone.error.code !== ROLE_CODES.nameTaken &&
    clone.error.code !== ROLE_CODES.nameReserved
      ? describeRoleError(clone.error)
      : null;
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>Clone {role?.name}</DialogTitle>
            <DialogDescription>
              The copy gets the same permissions as {role?.name} has now. It does not stay linked:
              later changes to the original do not change your copy.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="clone-name">Name of the new role</Label>
              <Input
                id="clone-name"
                autoComplete="off"
                aria-invalid={Boolean(nameError)}
                aria-describedby={nameError ? "clone-name-error" : undefined}
                {...form.register("name")}
              />
              {nameError ? (
                <p id="clone-name-error" className="text-xs text-status-danger">
                  {nameError}
                </p>
              ) : null}
            </div>
            {shownError ? (
              <p role="alert" className="text-sm text-status-danger">
                {shownError}
              </p>
            ) : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={clone.isPending}>
              {clone.isPending ? "Cloning…" : "Clone role"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
