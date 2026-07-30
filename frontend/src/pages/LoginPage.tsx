import { useState } from "react";
import { getErrorMessage, login } from "../services/api";
import type { CurrentUser } from "../types";

interface LoginPageProps {
  notice: string | null;
  onAuthenticated: (user: CurrentUser) => void;
}

export function LoginPage({ notice, onAuthenticated }: LoginPageProps) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    if (!username.trim() || !password) {
      setError("Enter your username and password.");
      return;
    }
    setSubmitting(true);
    try {
      const user = await login(username, password);
      setPassword("");
      onAuthenticated(user);
    } catch (requestError) {
      setPassword("");
      setError(getErrorMessage(requestError));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="login-shell">
      <section className="login-card" aria-labelledby="login-title">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">AI</span>
          <div>
            <span className="brand-eyebrow">Security operations</span>
            <strong>Threat Log Analyzer</strong>
          </div>
        </div>
        <span className="page-eyebrow">Protected investigation workspace</span>
        <h1 id="login-title">Sign in</h1>
        <p>
          Use an account created by an Administrator. Public registration is
          intentionally disabled.
        </p>
        {notice && <div className="inline-notice">{notice}</div>}
        {error && <div className="inline-error" role="alert">{error}</div>}
        <form onSubmit={submit} noValidate>
          <label>
            <span>Username</span>
            <input
              autoComplete="username"
              maxLength={64}
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoFocus
            />
          </label>
          <label>
            <span>Password</span>
            <input
              type="password"
              autoComplete="current-password"
              maxLength={256}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <button className="primary-button" type="submit" disabled={submitting}>
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <p className="login-setup">
          First installation? Create the initial Admin with the documented CLI
          command from the host or backend container.
        </p>
      </section>
    </main>
  );
}
