import { Check, Copy, Link2, TriangleAlert } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button.jsx";
import {
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { absoluteTime } from "@/features/executions/components/execution-bits.jsx";

/** "This link expires in 72 hours." from the expiry the server answered (the effective link lifetime of the Access policy). @param {string} expiresAt */
export function lifetimeText(expiresAt) {
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (!Number.isFinite(ms)) return "";
  const hours = Math.round(ms / 3_600_000);
  if (hours < 1) return "This link expires in less than an hour.";
  return `This link expires in ${hours} ${hours === 1 ? "hour" : "hours"}.`;
}

/**
 * T-52: the one-time invitation link, shown once. The link lives ONLY in this component's props (the mutation result of the parent,
 * `gcTime: 0`, reset on close): it is never written to a store, to browser storage, to the address bar or to the history, and it
 * disappears with the component. Closing before the link was copied asks for confirmation first ("The link will be lost").
 * @param {{ heading?: string, link: { setupLink: string, expiresAt: string, kind?: string },
 *   person?: string, onDone: () => void, confirmClose: boolean, onCancelClose: () => void,
 *   copied: boolean, setCopied: (value: boolean) => void }} props
 */
export function OneTimeLinkView({
  heading = "Invitation created",
  link,
  person,
  onDone,
  confirmClose,
  onCancelClose,
  copied,
  setCopied,
}) {
  const [announce, setAnnounce] = useState("");
  const copyRef = useRef(null);
  const fieldRef = useRef(null);
  const backRef = useRef(null);
  useEffect(() => {
    // focus moves to the Copy button (SCREENS T-52), or to the safe choice of the confirmation
    (confirmClose ? backRef : copyRef).current?.focus();
  }, [confirmClose]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(link.setupLink);
      setCopied(true);
      setAnnounce("Link copied");
    } catch {
      // the clipboard may be blocked: select the text so the person can copy it by hand
      fieldRef.current?.select();
      setAnnounce("Could not copy automatically. The link is selected: copy it with the keyboard.");
    }
  };

  if (confirmClose)
    return (
      <div role="alertdialog" aria-labelledby="link-lost-title" aria-describedby="link-lost-text">
        <DialogHeader>
          <DialogTitle id="link-lost-title" className="flex items-center gap-2">
            <TriangleAlert aria-hidden="true" className="size-4 text-status-warning" />
            The link will be lost
          </DialogTitle>
          <DialogDescription id="link-lost-text">
            You have not copied the link. It cannot be shown again; you would have to create a new
            link, which cancels this one.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button ref={backRef} variant="secondary" onClick={onCancelClose}>
            Go back
          </Button>
          <Button variant="destructive" onClick={onDone}>
            Close and lose the link
          </Button>
        </DialogFooter>
      </div>
    );

  return (
    <div>
      <DialogHeader>
        <DialogTitle className="flex items-center gap-2">
          <Link2 aria-hidden="true" className="size-4 text-muted-foreground" />
          {heading}
        </DialogTitle>
        <DialogDescription>
          {person ? `Send this link to ${person}. ` : ""}
          This link is shown once.{" "}
          <span data-testid="link-lifetime">{lifetimeText(link.expiresAt)}</span> It expires{" "}
          <time dateTime={link.expiresAt}>{absoluteTime(link.expiresAt)}</time> and can be used a
          single time. We cannot show it again; you can create a new link at any time, which cancels
          this one.
        </DialogDescription>
      </DialogHeader>
      <div className="space-y-3">
        <div className="space-y-1.5">
          <Label htmlFor="one-time-link">Invitation link</Label>
          <div className="flex gap-2">
            <Input
              id="one-time-link"
              ref={fieldRef}
              readOnly
              value={link.setupLink}
              className="font-mono text-xs"
              onFocus={(e) => e.currentTarget.select()}
              autoComplete="off"
              spellCheck={false}
              data-testid="one-time-link"
            />
            <Button ref={copyRef} variant="secondary" onClick={copy}>
              {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
              Copy link
            </Button>
          </div>
        </div>
        <p
          className="flex items-start gap-2 rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm"
          data-testid="link-once-notice"
        >
          <TriangleAlert
            aria-hidden="true"
            className="mt-0.5 size-4 shrink-0 text-status-warning"
          />
          <span>
            <span className="font-medium">This link cannot be shown again.</span> Anyone who has it
            can set the password for this invitation, so share it only with the person invited.
          </span>
        </p>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-[var(--foreground)]"
            checked={copied}
            onChange={(e) => setCopied(e.target.checked)}
          />
          I have copied the link
        </label>
        <p role="status" aria-live="polite" className="sr-only">
          {announce}
        </p>
      </div>
      <DialogFooter>
        <Button onClick={onDone} disabled={!copied}>
          Done
        </Button>
      </DialogFooter>
    </div>
  );
}
