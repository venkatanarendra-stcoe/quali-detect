import { zodResolver } from "@hookform/resolvers/zod";
import { Lock } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { toast } from "sonner";
import { SearchPicker } from "@/components/common/search-picker.jsx";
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
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet.jsx";
import { Textarea } from "@/components/ui/textarea.jsx";
import { MESSAGES, isPrivilegedRole } from "@/features/admin-changes/constants/index.js";
import { describeRefusal } from "@/features/admin-changes/constants/refusals.js";
import {
  isPendingApproval,
  useNotifyPendingApproval,
} from "@/features/admin-changes/hooks/use-pending-approval.js";
import { usePermissions } from "@/features/authorization/hooks/use-permissions.js";
import { useUserSearch } from "@/features/directory/hooks/use-directory.js";
import { useIaaRoles } from "@/features/users/hooks/use-users.js";
import { useDebouncedValue } from "@/hooks/use-debounced-value.js";
import { useAddMember, useCreateGroup, useUpdateGroup } from "../hooks/use-groups.js";
import { groupSchema } from "../schemas/group-schemas.js";

/** Create or rename a group (T-12 header menu). @param {{ open: boolean, onOpenChange: (o: boolean) => void, group?: any, onSaved?: (g: any) => void }} props */
export function GroupFormDialog({ open, onOpenChange, group, onSaved }) {
  const create = useCreateGroup();
  const update = useUpdateGroup();
  const mutation = group ? update : create;
  const form = useForm({
    resolver: zodResolver(groupSchema),
    values: { name: group?.name ?? "", description: group?.description ?? "" },
  });
  const errors = form.formState.errors;
  const close = () => {
    create.reset();
    update.reset();
    form.reset();
    onOpenChange(false);
  };
  const submit = form.handleSubmit((values) => {
    const body = { name: values.name, description: values.description ?? "" };
    mutation.mutate(group ? { groupId: group.id, body } : body, {
      onSuccess: (saved) => {
        toast.success(group ? "Group updated" : "Group created");
        onSaved?.(saved);
        close();
      },
    });
  });
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>{group ? "Edit group" : "New group"}</DialogTitle>
            <DialogDescription>
              Members receive every role assigned to the group. The group itself grants nothing.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="group-name">Name</Label>
              <Input
                id="group-name"
                autoComplete="off"
                aria-invalid={Boolean(errors.name)}
                aria-describedby={errors.name ? "group-name-error" : undefined}
                {...form.register("name")}
              />
              {errors.name ? (
                <p id="group-name-error" className="text-xs text-status-danger">
                  {errors.name.message}
                </p>
              ) : null}
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="group-description">Description (optional)</Label>
              <Textarea id="group-description" rows={3} {...form.register("description")} />
              {errors.description ? (
                <p className="text-xs text-status-danger">{errors.description.message}</p>
              ) : null}
            </div>
            {mutation.error ? (
              <p role="alert" className="text-sm text-status-danger">
                {describeRefusal(mutation.error, { context: "group" })}
              </p>
            ) : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? "Saving…" : group ? "Save" : "Create group"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Add a member (T-12). Before adding, the sheet lists the roles the person will gain. A group carrying privileged access turns the
 * button into "Request approval"; a group carrying access the VIEWER lacks disables it with the SCREENS wording (usability only: a
 * `ROLE_ESCALATION` answer shows the same text with a count).
 * @param {{ open: boolean, onOpenChange: (o: boolean) => void, group: any, assignments: any[], memberIds: string[] }} props
 */
export function AddMemberSheet({ open, onOpenChange, group, assignments, memberIds }) {
  const [query, setQuery] = useState("");
  const [person, setPerson] = useState(null);
  const debounced = useDebouncedValue(query);
  const people = useUserSearch(debounced, { enabled: open });
  const roles = useIaaRoles({ enabled: open });
  const permissions = usePermissions();
  const add = useAddMember();
  const notify = useNotifyPendingApproval();

  const gained = (assignments ?? []).map(
    (a) => (roles.data ?? []).find((r) => r.id === a.role.id) ?? a.role,
  );
  const privileged = gained.some((r) => isPrivilegedRole(r));
  const mine = new Set(permissions.tenant ?? []);
  const lacksAccess = gained.some((r) => (r.tenantPermissions ?? []).some((k) => !mine.has(k)));
  const options = (people.data ?? [])
    .filter((u) => !memberIds.includes(u.userId))
    .map((u) => ({ id: u.userId, label: u.name ?? u.email, hint: u.email }));

  const close = () => {
    add.reset();
    setQuery("");
    setPerson(null);
    onOpenChange(false);
  };
  const submit = (event) => {
    event.preventDefault();
    add.mutate(
      { groupId: group.id, userId: person.id },
      {
        onSuccess: (result) => {
          if (isPendingApproval(result)) notify(result.requestId);
          else toast.success(`${person.label} added to ${group.name}`);
          close();
        },
      },
    );
  };

  return (
    <Sheet open={open} onOpenChange={(next) => !next && close()}>
      <SheetContent aria-describedby="add-member-desc">
        <SheetTitle className="text-lg font-semibold">Add member to {group.name}</SheetTitle>
        <SheetDescription id="add-member-desc" className="text-sm text-muted-foreground">
          Members receive every role assigned to this group.
        </SheetDescription>
        <form onSubmit={submit} className="flex flex-1 flex-col gap-4">
          <SearchPicker
            id="add-member-person"
            label="Person"
            placeholder="Search by name or email"
            query={query}
            onQueryChange={setQuery}
            options={options}
            isLoading={people.isFetching}
            error={people.error}
            selected={person}
            onSelect={setPerson}
            onClear={() => setPerson(null)}
          />
          <section aria-labelledby="gain-title" className="space-y-1.5">
            <h3 id="gain-title" className="text-sm font-medium">
              {person ? `${person.label} will gain` : "The person will gain"}
            </h3>
            {gained.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No roles. This group has no role assignments yet.
              </p>
            ) : (
              <ul className="space-y-1 text-sm">
                {gained.map((r) => (
                  <li key={r.id} className="flex items-center gap-2">
                    <span>{r.name}</span>
                    {isPrivilegedRole(r) ? (
                      <span title="Privileged access" className="inline-flex">
                        <Lock aria-hidden="true" className="size-3.5 text-muted-foreground" />
                        <span className="sr-only">Privileged access</span>
                      </span>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </section>
          {privileged ? (
            <p className="rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm">
              {MESSAGES.privilegedRole}
            </p>
          ) : null}
          {lacksAccess ? (
            <p role="status" className="text-sm text-status-danger">
              You cannot add people to this group because it carries access you do not hold.
            </p>
          ) : null}
          {add.error ? (
            <p role="alert" className="text-sm text-status-danger">
              {describeRefusal(add.error, { context: "group" })}
            </p>
          ) : null}
          <div className="mt-auto flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" disabled={!person || lacksAccess || add.isPending}>
              {add.isPending ? "Working…" : privileged ? "Request approval" : "Add member"}
            </Button>
          </div>
        </form>
      </SheetContent>
    </Sheet>
  );
}
