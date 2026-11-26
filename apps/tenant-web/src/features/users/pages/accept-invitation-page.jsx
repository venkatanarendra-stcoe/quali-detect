import { zodResolver } from "@hookform/resolvers/zod";
import { Check, Circle, Eye, EyeOff, Shield } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { Link } from "react-router";
import { Button } from "@/components/ui/button.jsx";
import { Input } from "@/components/ui/input.jsx";
import { Label } from "@/components/ui/label.jsx";
import { isApiError } from "@/lib/api/index.js";
import { cn } from "@/lib/cn.js";
import { useRedeemInvitation } from "../hooks/use-users.js";
import { PASSWORD_MIN, acceptInvitationSchema, lengthHint } from "../schemas/user-schemas.js";

const GENERIC_FAILURE =
  "This link is invalid or has expired. Ask your administrator for a new one.";

/**
 * The token of the one-time link lives in the URL FRAGMENT (`#t=<token>`), which is never sent to a server. It is read once, removed
 * from the address bar with `history.replaceState` immediately, and kept only in memory (module variable, cleared on unmount; never
 * in storage, in the router state or in a log). A second read finds nothing, so a reload shows the generic failure.
 */
let capturedToken = null;
function captureToken() {
  if (capturedToken !== null) return capturedToken;
  let token = "";
  try {
    const hash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
    token = new URLSearchParams(hash).get("t") ?? "";
    if (window.location.hash) {
      window.history.replaceState(
        window.history.state,
        "",
        `${window.location.pathname}${window.location.search}`,
      );
    }
  } catch {
    token = "";
  }
  capturedToken = token.slice(0, 512);
  return capturedToken;
}

function Frame({ children }) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-background p-4">
      <div className="w-full max-w-sm rounded-md border border-border bg-card p-6">
        <div className="mb-6 flex items-center gap-2">
          <Shield aria-hidden="true" className="size-5 text-foreground" strokeWidth={1.75} />
          <span className="text-base font-semibold">QmentisAI</span>
        </div>
        {children}
      </div>
    </main>
  );
}

function Rule({ met, children }) {
  return (
    <li className="flex items-center gap-2 text-xs">
      {met ? (
        <Check aria-hidden="true" className="size-3.5 text-status-success" />
      ) : (
        <Circle aria-hidden="true" className="size-3.5 text-muted-foreground" />
      )}
      <span className={met ? "text-foreground" : "text-muted-foreground"}>
        {children}
        <span className="sr-only">{met ? " (met)" : " (not met yet)"}</span>
      </span>
    </li>
  );
}

/** T-53 Accept invitation and set password. Public: no session, no permission, no unauthorized state. */
export function AcceptInvitationPage() {
  const [token] = useState(captureToken);
  const redeem = useRedeemInvitation();
  const [show, setShow] = useState(false);
  const [done, setDone] = useState(false);
  const [organization, setOrganization] = useState(null);
  const summaryRef = useRef(null);
  const form = useForm({
    resolver: zodResolver(acceptInvitationSchema),
    defaultValues: { password: "", confirm: "" },
  });
  const password = useWatch({ control: form.control, name: "password" });
  const hint = lengthHint(password);
  const errors = form.formState.errors;

  useEffect(
    () => () => {
      capturedToken = null; // the token does not outlive the page
      redeem.reset();
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps -- cleanup on unmount only
    [],
  );
  useEffect(() => {
    if (redeem.isError) summaryRef.current?.focus();
  }, [redeem.isError]);

  const submit = form.handleSubmit((values) =>
    redeem.mutate(
      { token, password: values.password },
      {
        onSuccess: (result) => {
          form.reset();
          capturedToken = null;
          if (typeof result?.organizationName === "string")
            setOrganization(result.organizationName);
          setDone(true);
        },
      },
    ),
  );

  if (!token && !done)
    return (
      <Frame>
        <h1 className="text-xl leading-7 font-semibold">Link not valid</h1>
        <p role="alert" className="mt-2 text-sm text-muted-foreground">
          {GENERIC_FAILURE}
        </p>
        <Button asChild variant="secondary" className="mt-4">
          <Link to="/login">Go to sign in</Link>
        </Button>
      </Frame>
    );

  if (done)
    return (
      <Frame>
        <h1 className="text-xl leading-7 font-semibold">Password set</h1>
        <p role="status" className="mt-2 mb-4 text-sm text-muted-foreground">
          Your password is set. Sign in to continue.
          {organization ? ` You can now join ${organization}.` : ""}
        </p>
        <Button asChild size="lg" className="w-full">
          <Link to="/login">Sign in</Link>
        </Button>
      </Frame>
    );

  const throttled = isApiError(redeem.error) && redeem.error.code === "RATE_LIMITED";
  const wait = throttled
    ? Math.max(1, Math.ceil(Number(redeem.error.details?.retryAfterSeconds) || 30))
    : 0;
  const failure = redeem.isError
    ? throttled
      ? `Too many attempts. Try again in ${wait} seconds.`
      : GENERIC_FAILURE // one message for every other cause: no hint which
    : null;

  return (
    <Frame>
      <h1 className="text-xl leading-7 font-semibold">Set your password</h1>
      <p className="mt-1 mb-4 text-sm text-muted-foreground">
        Choose a password to finish accepting your invitation.
      </p>
      {failure ? (
        <div
          ref={summaryRef}
          tabIndex={-1}
          role="alert"
          className="mb-4 rounded-sm border border-border-strong bg-secondary px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <p className="text-status-danger">{failure}</p>
        </div>
      ) : null}
      <form onSubmit={submit} noValidate className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="new-password">Password</Label>
          <div className="relative">
            <Input
              id="new-password"
              type={show ? "text" : "password"}
              autoComplete="new-password"
              className="pr-10"
              aria-invalid={Boolean(errors.password)}
              aria-describedby={cn("password-rules", errors.password && "password-error")}
              {...form.register("password")}
            />
            <button
              type="button"
              onClick={() => setShow((v) => !v)}
              aria-label={show ? "Hide passwords" : "Show passwords"}
              aria-pressed={show}
              className="absolute top-1 right-1 flex size-7 items-center justify-center rounded-sm text-muted-foreground outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
            >
              {show ? (
                <EyeOff aria-hidden="true" className="size-4" />
              ) : (
                <Eye aria-hidden="true" className="size-4" />
              )}
            </button>
          </div>
          {errors.password ? (
            <p id="password-error" className="text-xs text-status-danger">
              {errors.password.message}
            </p>
          ) : null}
          <ul id="password-rules" aria-label="Password rules" className="space-y-1 pt-1">
            <Rule met={password.length >= PASSWORD_MIN}>At least {PASSWORD_MIN} characters</Rule>
          </ul>
          <div className="flex items-center gap-2 pt-1" data-testid="strength">
            <span aria-hidden="true" className="flex flex-1 gap-1">
              {[1, 2, 3].map((n) => (
                <span
                  key={n}
                  className={cn(
                    "h-1 flex-1 rounded-full",
                    hint.level >= n ? "bg-foreground" : "bg-border",
                  )}
                />
              ))}
            </span>
            <span role="status" aria-live="polite" className="text-xs text-muted-foreground">
              {hint.text}
            </span>
          </div>
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="confirm-password">Confirm password</Label>
          <Input
            id="confirm-password"
            type={show ? "text" : "password"}
            autoComplete="new-password"
            aria-invalid={Boolean(errors.confirm)}
            aria-describedby={errors.confirm ? "confirm-error" : undefined}
            {...form.register("confirm")}
          />
          {errors.confirm ? (
            <p id="confirm-error" className="text-xs text-status-danger">
              {errors.confirm.message}
            </p>
          ) : null}
        </div>
        <Button type="submit" size="lg" className="w-full" disabled={redeem.isPending}>
          {redeem.isPending ? "Setting password…" : "Set password"}
        </Button>
      </form>
    </Frame>
  );
}
