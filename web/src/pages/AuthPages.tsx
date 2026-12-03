import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import * as ep from "../api/endpoints";
import { useAuth } from "../auth";
import { ErrorMessage, Field, Notice, PageTitle } from "../components/ui";
import { useAction } from "../lib/hooks";
import { clearPendingInvitation, getPendingInvitation, setPendingInvitation } from "../lib/pending";
import { resetTakenToken, safeNext, takeTokenFromUrl } from "../lib/safe";

export function LoginPage() {
  const { signIn, completeMfa, notice } = useAuth();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  // The MFA challenge lives in component state only (never in a URL or storage).
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [expired, setExpired] = useState(false);
  const done = () => navigate(safeNext(params.get("next")), { replace: true });
  const first = useAction(async () => {
    setExpired(false);
    const c = await signIn(email.trim(), password);
    setPassword("");
    if (c !== null) setChallenge(c);
    else done();
  });
  const second = useAction(async () => {
    if (challenge === null) return;
    try {
      await completeMfa(challenge, code.trim());
    } catch (error) {
      setCode("");
      throw error;
    }
    setCode("");
    done();
  });
  if (challenge !== null) {
    return (
      <main className="auth">
        <PageTitle>Second step</PageTitle>
        <form
          aria-label="Two-factor code"
          onSubmit={(e) => {
            e.preventDefault();
            void second.run();
          }}
        >
          <Field label="Authenticator code or recovery code" hint="The 6 digit code from your authenticator app, or one recovery code.">
            {(id, hint) => (
              <input
                id={id}
                aria-describedby={hint}
                autoComplete="one-time-code"
                inputMode="text"
                required
                maxLength={64}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            )}
          </Field>
          <ErrorMessage error={second.error} />
          <button type="submit" disabled={second.pending}>
            {second.pending ? "Checking…" : "Verify"}
          </button>{" "}
          <button
            type="button"
            onClick={() => {
              setChallenge(null);
              setCode("");
              setExpired(true);
              second.clearError();
            }}
          >
            Start over
          </button>
        </form>
      </main>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void first.run();
  };
  return (
    <main className="auth">
      <PageTitle>Sign in to LogSphere</PageTitle>
      {notice ? <Notice>{notice}</Notice> : null}
      {expired ? <Notice>Sign in again with your password to get a new code prompt.</Notice> : null}
      <form onSubmit={submit} aria-label="Sign in">
        <Field label="Email">
          {(id) => (
            <input id={id} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <input
              id={id}
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          )}
        </Field>
        <ErrorMessage error={first.error} />
        <button type="submit" disabled={first.pending}>
          {first.pending ? "Signing in…" : "Sign in"}
        </button>
      </form>
      <p>
        <Link to="/forgot-password">Forgot your password?</Link> · <Link to="/register">Create an account</Link>
      </p>
    </main>
  );
}

export function RegisterPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const mismatch = confirm !== "" && confirm !== password;
  const action = useAction(async () => {
    const result = await ep.register(email.trim(), password);
    setPassword("");
    setConfirm("");
    setDone(result.message);
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!mismatch) void action.run();
  };
  if (done) {
    return (
      <main className="auth">
        <PageTitle>Check your details</PageTitle>
        <Notice>{done}</Notice>
        <p>
          <Link to="/login">Go to sign in</Link>
        </p>
      </main>
    );
  }
  return (
    <main className="auth">
      <PageTitle>Create your account</PageTitle>
      <form onSubmit={submit} aria-label="Register">
        <Field label="Email">
          {(id) => <input id={id} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />}
        </Field>
        <Field label="Password" hint="10 to 128 characters.">
          {(id, hint) => (
            <input
              id={id}
              aria-describedby={hint}
              type="password"
              autoComplete="new-password"
              required
              minLength={10}
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          )}
        </Field>
        <Field label="Repeat password">
          {(id) => (
            <input
              id={id}
              type="password"
              autoComplete="new-password"
              required
              aria-invalid={mismatch}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
            />
          )}
        </Field>
        {mismatch ? <p role="alert" className="error">The passwords do not match.</p> : null}
        <ErrorMessage error={action.error} />
        <button type="submit" disabled={action.pending || mismatch}>
          {action.pending ? "Creating…" : "Create account"}
        </button>
      </form>
      <p>
        <Link to="/login">Already have an account?</Link>
      </p>
    </main>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [done, setDone] = useState<string | null>(null);
  const action = useAction(async () => {
    const result = await ep.forgotPassword(email.trim());
    setDone(result.message);
  });
  return (
    <main className="auth">
      <PageTitle>Reset your password</PageTitle>
      {done ? (
        <Notice>{done}</Notice>
      ) : (
        <form
          aria-label="Forgot password"
          onSubmit={(e) => {
            e.preventDefault();
            void action.run();
          }}
        >
          <Field label="Email">
            {(id) => <input id={id} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />}
          </Field>
          <ErrorMessage error={action.error} />
          <button type="submit" disabled={action.pending}>
            {action.pending ? "Sending…" : "Send reset link"}
          </button>
        </form>
      )}
      <p>
        <Link to="/login">Back to sign in</Link>
      </p>
    </main>
  );
}

export function ResetPasswordPage() {
  // The token comes from the emailed link and leaves the address bar immediately.
  const [token] = useState(() => takeTokenFromUrl());
  useEffect(() => resetTakenToken, []);
  const [password, setPassword] = useState("");
  const [done, setDone] = useState(false);
  const action = useAction(async () => {
    await ep.resetPassword(token, password);
    setPassword("");
    setDone(true);
  });
  return (
    <main className="auth">
      <PageTitle>Choose a new password</PageTitle>
      {done ? (
        <>
          <Notice>Your password was changed. You were signed out everywhere.</Notice>
          <p>
            <Link to="/login">Sign in</Link>
          </p>
        </>
      ) : token === "" ? (
        <p role="alert" className="error">
          This reset link is missing its token. Request a new link.
        </p>
      ) : (
        <form
          aria-label="Reset password"
          onSubmit={(e) => {
            e.preventDefault();
            void action.run();
          }}
        >
          <Field label="New password" hint="10 to 128 characters.">
            {(id, hint) => (
              <input
                id={id}
                aria-describedby={hint}
                type="password"
                autoComplete="new-password"
                required
                minLength={10}
                maxLength={128}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            )}
          </Field>
          <ErrorMessage error={action.error} />
          <button type="submit" disabled={action.pending}>
            {action.pending ? "Saving…" : "Set new password"}
          </button>
        </form>
      )}
    </main>
  );
}

export function AcceptInvitationPage() {
  const { me, refreshMe } = useAuth();
  const navigate = useNavigate();
  const [token] = useState(() => takeTokenFromUrl() || getPendingInvitation());
  useEffect(() => resetTakenToken, []);
  useEffect(() => {
    if (token) setPendingInvitation(token);
  }, [token]);
  const action = useAction(async () => {
    const org = await ep.acceptInvitation(token);
    clearPendingInvitation();
    await refreshMe();
    navigate(`/o/${encodeURIComponent(org.id)}/projects`, { replace: true });
  });
  return (
    <main className="auth">
      <PageTitle>Accept invitation</PageTitle>
      {token === "" ? (
        <p role="alert" className="error">
          This invitation link is missing its token.
        </p>
      ) : !me ? (
        <p>
          <Link to="/login?next=/accept-invitation">Sign in</Link> or{" "}
          <Link to="/register">create an account</Link> with the invited email address to accept.
        </p>
      ) : (
        <>
          <p>
            Signed in as <strong>{me.email}</strong>. The invitation only works for the address it was sent to.
          </p>
          <ErrorMessage error={action.error} />
          <button type="button" disabled={action.pending} onClick={() => void action.run()}>
            {action.pending ? "Accepting…" : "Accept invitation"}
          </button>
        </>
      )}
    </main>
  );
}

export function VerifyEmailPage() {
  const { me, refreshMe } = useAuth();
  const [token] = useState(() => takeTokenFromUrl());
  useEffect(() => resetTakenToken, []);
  const [state, setState] = useState<"idle" | "ok">("idle");
  const action = useAction(async () => {
    await ep.verifyEmail(token);
    setState("ok");
    if (me) await refreshMe().catch(() => {});
  });
  // One automatic attempt per page view; the ref-lock in useAction stops a second one.
  const started = useRef(false);
  useEffect(() => {
    if (token !== "" && !started.current) {
      started.current = true;
      void action.run();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <main className="auth">
      <PageTitle>Verify your email</PageTitle>
      {token === "" ? (
        <p role="alert" className="error">
          This verification link is missing its token. Request a new link from your account page.
        </p>
      ) : state === "ok" ? (
        <Notice>Your email address is verified.</Notice>
      ) : action.error ? (
        <>
          <ErrorMessage error={action.error} />
          <button type="button" onClick={() => void action.run()}>
            Try again
          </button>
        </>
      ) : (
        <p role="status">Verifying…</p>
      )}
      <p>
        <Link to="/">Go to the dashboard</Link>
      </p>
    </main>
  );
}
