import { useEffect, useState } from "react";
import {
  changePassword,
  getErrorMessage,
  getSessions,
  revokeSession
} from "../services/api";
import type { AuthSession, CurrentUser, NotificationMessage } from "../types";
import { formatDate } from "../utils/format";

interface AccountPageProps {
  user: CurrentUser;
  onSignedOut: (notice: string) => void;
  onNotify: (message: NotificationMessage) => void;
}

export function AccountPage({ user, onSignedOut, onNotify }: AccountPageProps) {
  const [sessions, setSessions] = useState<AuthSession[]>([]);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function loadSessions() {
    try {
      setSessions(await getSessions());
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  useEffect(() => {
    void loadSessions();
  }, []);

  async function submitPassword(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    if (newPassword !== confirmPassword) {
      setError("New passwords do not match.");
      return;
    }
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      onSignedOut("Password changed. Sign in again with your new password.");
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  async function revoke(selected: AuthSession) {
    if (!window.confirm("Revoke this session?")) return;
    try {
      await revokeSession(selected.id);
      if (selected.is_current) {
        onSignedOut("Your current session was revoked.");
      } else {
        await loadSessions();
        onNotify({
          id: Date.now(),
          type: "success",
          message: "Session revoked."
        });
      }
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  return (
    <section className="page-section" aria-labelledby="account-title">
      <div className="page-intro">
        <div>
          <p className="page-eyebrow">Identity and sessions</p>
          <h2 id="account-title">Account security</h2>
          <p>{user.display_name} · {user.username} · {user.role}</p>
        </div>
      </div>
      {error && <div className="inline-error" role="alert">{error}</div>}
      <div className="account-grid">
        <article className="panel account-card">
          <h3>Change password</h3>
          <p>Changing your password revokes every active session.</p>
          <form onSubmit={submitPassword} noValidate>
            <label>
              <span>Current password</span>
              <input
                type="password"
                autoComplete="current-password"
                maxLength={256}
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
              />
            </label>
            <label>
              <span>New password</span>
              <input
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={256}
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
              />
            </label>
            <label>
              <span>Confirm new password</span>
              <input
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={256}
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
              />
            </label>
            <button className="primary-button" type="submit">
              Change password
            </button>
          </form>
        </article>
        <article className="panel account-card">
          <h3>Active sessions</h3>
          <div className="session-list">
            {sessions.map((session) => (
              <div className="session-item" key={session.id}>
                <div>
                  <strong>
                    {session.is_current ? "Current session" : `Session #${session.id}`}
                  </strong>
                  <span>{session.ip_address} · {session.user_agent}</span>
                  <span>Last seen {formatDate(session.last_seen_at)}</span>
                </div>
                <button
                  className="danger-button"
                  type="button"
                  onClick={() => void revoke(session)}
                >
                  Revoke
                </button>
              </div>
            ))}
            {!sessions.length && <p>No active sessions.</p>}
          </div>
        </article>
      </div>
    </section>
  );
}
