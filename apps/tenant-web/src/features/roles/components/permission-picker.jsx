import {
  PERMISSION_GROUPS,
  findUngrantableKeys,
  isGrantableWithoutHolding,
  partitionPermissionKeys,
  permissionGroupOf,
} from "@qmentisai/shared";
import { ChevronDown, ChevronRight, Search } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { Input } from "@/components/ui/input.jsx";
import { usePermissions } from "@/features/authorization/hooks/use-permissions.js";
import { ROLE_MESSAGES } from "../constants/index.js";
import { KeyText, PrivilegedMark, ScopeMark } from "./role-bits.jsx";

/**
 * What the editor may do with a key, by the SAME grant rule the server enforces (`findUngrantableKeys` of `@qmentisai/shared`): `addable`
 * (held, or one of the two approval keys for an administrator) and `exemptOnly` (addable only because of that exemption: "never to
 * yourself"). Usability only; the API decides and refuses with 403 ROLE_ESCALATION.
 * @param {any} permissions the signed-in user's permission set (`GET /me`)
 * @param {string} key
 */
export function grantState(permissions, key) {
  const keys = partitionPermissionKeys([key]);
  const target = { scope: "tenant" };
  const addable = findUngrantableKeys(permissions, keys, target, { self: false }).length === 0;
  const held = findUngrantableKeys(permissions, keys, target, { self: true }).length === 0;
  return { addable, held, exemptOnly: addable && !held && isGrantableWithoutHolding(key) };
}

/**
 * The permission picker (T-16): the catalogue grouped by `PERMISSION_GROUPS` (generated from it, so a new key cannot be missing), a search,
 * collapsible groups with `aria-expanded`, each key a labelled checkbox with its description and markers. A key the editor does not hold
 * can be unchecked (anyone with `role.manage` may remove keys) but not added: it is disabled with the exact reason.
 * @param {{ value: string[], onChange?: (next: string[]) => void, readOnly?: boolean, id?: string }} props
 */
export function PermissionPicker({ value, onChange, readOnly = false, id }) {
  const reactId = useId();
  const base = id ?? reactId;
  const permissions = usePermissions();
  const selected = useMemo(() => new Set(value), [value]);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(() => new Set());
  const needle = query.trim().toLowerCase();

  const groups = useMemo(
    () =>
      PERMISSION_GROUPS.map((group) => ({
        ...group,
        visible: group.keys.filter(
          (k) =>
            !needle ||
            k.key.includes(needle) ||
            k.description.toLowerCase().includes(needle) ||
            group.label.toLowerCase().includes(needle),
        ),
      })).filter(
        (g) => g.visible.length > 0 && (!readOnly || g.keys.some((k) => selected.has(k.key))),
      ),
    [needle, readOnly, selected],
  );

  const toggle = (key, on) => {
    // a group the person is working in stays open, even when its last selection is removed
    const groupId = permissionGroupOf(key);
    setOpen((current) => (current.has(groupId) ? current : new Set(current).add(groupId)));
    const next = new Set(selected);
    if (on) next.add(key);
    else next.delete(key);
    onChange?.([...next].sort());
  };
  const toggleGroup = (group, expanded) =>
    setOpen((current) => {
      const next = new Set(current);
      const keyOf = group.id;
      // a group is open when it was opened by hand, or has a selection and was not closed by hand; `closed:` marks a hand-closed one
      if (expanded) {
        next.add(keyOf);
        next.delete(`closed:${keyOf}`);
      } else {
        next.delete(keyOf);
        next.add(`closed:${keyOf}`);
      }
      return next;
    });
  const isOpen = (group) =>
    Boolean(needle) ||
    open.has(group.id) ||
    (!open.has(`closed:${group.id}`) && (readOnly || group.keys.some((k) => selected.has(k.key))));

  return (
    <div className="space-y-3">
      {!readOnly || value.length > 12 ? (
        <div className="relative max-w-sm">
          <label htmlFor={`${base}-search`} className="sr-only">
            Search permissions
          </label>
          <Search
            aria-hidden="true"
            className="pointer-events-none absolute top-2 left-2.5 size-4 text-muted-foreground"
          />
          <Input
            id={`${base}-search`}
            type="search"
            className="pl-8"
            placeholder="Search permissions"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            autoComplete="off"
          />
        </div>
      ) : null}
      {groups.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {needle ? "No permission matches your search." : "No permissions."}
        </p>
      ) : null}
      <ul className="divide-y divide-border rounded-md border border-border">
        {groups.map((group) => {
          const expanded = isOpen(group);
          const count = group.keys.filter((k) => selected.has(k.key)).length;
          const allAddable = group.keys.every((k) => grantState(permissions, k.key).addable);
          const allSelected = group.visible.every((k) => selected.has(k.key));
          return (
            <li key={group.id}>
              <h3 className="m-0 flex items-center gap-2 px-3 py-2">
                <button
                  type="button"
                  className="flex flex-1 items-center gap-2 rounded-sm text-left text-sm font-semibold outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  aria-expanded={expanded}
                  aria-controls={`${base}-${group.id}`}
                  onClick={() => toggleGroup(group, !expanded)}
                >
                  {expanded ? (
                    <ChevronDown aria-hidden="true" className="size-4" />
                  ) : (
                    <ChevronRight aria-hidden="true" className="size-4" />
                  )}
                  {group.label}
                  <span className="text-xs font-normal text-muted-foreground">
                    {count} of {group.keys.length} selected
                  </span>
                </button>
                {!readOnly && allAddable && expanded ? (
                  <button
                    type="button"
                    className="rounded-sm px-1.5 py-0.5 text-xs text-primary-text underline-offset-4 outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring"
                    onClick={() => {
                      const next = new Set(selected);
                      for (const k of group.visible) {
                        if (allSelected) next.delete(k.key);
                        else next.add(k.key);
                      }
                      onChange?.([...next].sort());
                    }}
                  >
                    {allSelected ? "Clear" : "Select all"}
                    <span className="sr-only"> in {group.label}</span>
                  </button>
                ) : null}
              </h3>
              {expanded ? (
                <ul id={`${base}-${group.id}`} className="space-y-0.5 px-3 pb-3">
                  {group.visible.map((k) => {
                    const checked = selected.has(k.key);
                    const state = grantState(permissions, k.key);
                    const disabled = readOnly || (!checked && !state.addable);
                    const noteId = `${base}-${k.key}-note`;
                    const note = readOnly
                      ? null
                      : !checked && !state.addable
                        ? ROLE_MESSAGES.notHeld
                        : checked && !state.held && !state.exemptOnly
                          ? "You do not hold this permission: you can remove it, but not add it back."
                          : state.exemptOnly
                            ? ROLE_MESSAGES.exemptKey
                            : null;
                    return (
                      <li
                        key={k.key}
                        className="flex flex-wrap items-start gap-x-2 gap-y-1 rounded-sm px-1 py-1.5"
                      >
                        <input
                          id={`${base}-${k.key}`}
                          type="checkbox"
                          className="mt-1 size-4 accent-[var(--primary)]"
                          checked={checked}
                          disabled={disabled}
                          aria-describedby={`${base}-${k.key}-desc${note ? ` ${noteId}` : ""}`}
                          onChange={(e) => toggle(k.key, e.target.checked)}
                        />
                        <div className="min-w-48 flex-1 basis-0 break-words">
                          <label htmlFor={`${base}-${k.key}`} className="block text-sm">
                            <KeyText>{k.key}</KeyText>
                          </label>
                          <p id={`${base}-${k.key}-desc`} className="text-sm text-muted-foreground">
                            {k.description}
                          </p>
                          {note ? (
                            <p id={noteId} className="text-xs text-subtle-foreground">
                              {note}
                            </p>
                          ) : null}
                        </div>
                        <span className="ml-6 flex shrink-0 flex-wrap gap-1 sm:ml-0 sm:justify-end">
                          <ScopeMark scope={k.scope} />
                          {k.privileged ? <PrivilegedMark /> : null}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
