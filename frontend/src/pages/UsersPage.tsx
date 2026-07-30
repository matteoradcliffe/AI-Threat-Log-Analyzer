import { useEffect, useRef, useState } from "react";
import {
  createUser,
  getErrorMessage,
  getUserSessions,
  getUsers,
  resetUserPassword,
  revokeUserSessions,
  setUserActive,
  updateUser
} from "../services/api";
import type {
  AuthSession,
  CurrentUser,
  NotificationMessage,
  UserRole
} from "../types";

interface UsersPageProps {
  currentUser: CurrentUser;
  onNotify: (message: NotificationMessage) => void;
}

export function UsersPage({ currentUser, onNotify }: UsersPageProps) {
  const [users, setUsers] = useState<CurrentUser[]>([]);
  const [search, setSearch] = useState("");
  const [role, setRole] = useState<"" | UserRole>("");
  const [error, setError] = useState<string | null>(null);
  const [newUser, setNewUser] = useState({
    username: "",
    display_name: "",
    password: "",
    role: "viewer" as UserRole
  });
  const [sessions, setSessions] = useState<{
    user: CurrentUser;
    values: AuthSession[];
  } | null>(null);
  const [resetTarget, setResetTarget] = useState<CurrentUser | null>(null);
  const [resetPasswordValue, setResetPasswordValue] = useState("");
  const dialogRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!sessions && !resetTarget) return;
    const previousFocus = document.activeElement as HTMLElement | null;
    const dialog = dialogRef.current;
    const focusable = () =>
      Array.from(
        dialog?.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
        ) ?? []
      );
    focusable()[0]?.focus();

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setSessions(null);
        setResetPasswordValue("");
        setResetTarget(null);
        return;
      }
      if (event.key !== "Tab") return;
      const candidates = focusable();
      if (!candidates.length) return;
      const first = candidates[0];
      const last = candidates[candidates.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      previousFocus?.focus();
    };
  }, [sessions, resetTarget]);

  async function load() {
    try {
      setError(null);
      setUsers(await getUsers({ search, role, limit: 200 }));
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function submitCreate(event: React.FormEvent) {
    event.preventDefault();
    try {
      await createUser(newUser);
      setNewUser({
        username: "",
        display_name: "",
        password: "",
        role: "viewer"
      });
      await load();
      onNotify({
        id: Date.now(),
        type: "success",
        message: "User created."
      });
    } catch (requestError) {
      setNewUser((current) => ({ ...current, password: "" }));
      setError(getErrorMessage(requestError));
    }
  }

  async function changeRole(user: CurrentUser, nextRole: UserRole) {
    if (!window.confirm(`Change ${user.username} to ${nextRole}?`)) return;
    try {
      await updateUser(user.id, { role: nextRole });
      await load();
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  async function toggleActive(user: CurrentUser) {
    const action = user.is_active ? "deactivate" : "activate";
    if (!window.confirm(`${action} ${user.username}?`)) return;
    try {
      await setUserActive(user.id, !user.is_active);
      await load();
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  async function applyPasswordReset(event: React.FormEvent) {
    event.preventDefault();
    if (!resetTarget) return;
    if (!window.confirm("Reset this password and revoke all sessions?")) return;
    try {
      await resetUserPassword(resetTarget.id, resetPasswordValue);
      const username = resetTarget.username;
      setResetPasswordValue("");
      setResetTarget(null);
      await load();
      onNotify({
        id: Date.now(),
        type: "success",
        message: `Password reset for ${username}.`
      });
    } catch (requestError) {
      setResetPasswordValue("");
      setError(getErrorMessage(requestError));
    }
  }

  async function inspectSessions(user: CurrentUser) {
    try {
      setSessions({ user, values: await getUserSessions(user.id) });
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  async function revokeAll(user: CurrentUser) {
    if (!window.confirm(`Revoke every session for ${user.username}?`)) return;
    try {
      await revokeUserSessions(user.id);
      await inspectSessions(user);
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  return (
    <section className="page-section" aria-labelledby="users-title">
      <div className="page-intro">
        <div>
          <p className="page-eyebrow">Administration</p>
          <h2 id="users-title">Users</h2>
          <p>Create accounts, assign roles, and revoke access.</p>
        </div>
      </div>
      {error && <div className="inline-error" role="alert">{error}</div>}
      <article className="panel admin-create">
        <h3>Create user</h3>
        <form onSubmit={submitCreate} noValidate>
          <label>
            <span>Username</span>
            <input
              maxLength={64}
              value={newUser.username}
              onChange={(event) =>
                setNewUser({ ...newUser, username: event.target.value })
              }
            />
          </label>
          <label>
            <span>Display name</span>
            <input
              maxLength={100}
              value={newUser.display_name}
              onChange={(event) =>
                setNewUser({ ...newUser, display_name: event.target.value })
              }
            />
          </label>
          <label>
            <span>Initial password</span>
            <input
              type="password"
              autoComplete="new-password"
              minLength={12}
              maxLength={256}
              value={newUser.password}
              onChange={(event) =>
                setNewUser({ ...newUser, password: event.target.value })
              }
            />
          </label>
          <label>
            <span>Role</span>
            <select
              value={newUser.role}
              onChange={(event) =>
                setNewUser({ ...newUser, role: event.target.value as UserRole })
              }
            >
              <option value="viewer">Viewer</option>
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <button className="primary-button" type="submit">Create user</button>
        </form>
      </article>
      <form
        className="filter-panel"
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <label>
          <span>Search users</span>
          <input value={search} onChange={(event) => setSearch(event.target.value)} />
        </label>
        <label>
          <span>Role</span>
          <select value={role} onChange={(event) => setRole(event.target.value as "" | UserRole)}>
            <option value="">All roles</option>
            <option value="viewer">Viewer</option>
            <option value="analyst">Analyst</option>
            <option value="admin">Admin</option>
          </select>
        </label>
        <button className="secondary-button" type="submit">Apply filters</button>
      </form>
      <div className="table-card">
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>User</th><th>Role</th><th>Status</th><th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td>
                    <strong>{user.display_name}</strong>
                    <span className="table-subtext">{user.username}</span>
                  </td>
                  <td>
                    <select
                      aria-label={`Role for ${user.username}`}
                      value={user.role}
                      onChange={(event) =>
                        void changeRole(user, event.target.value as UserRole)
                      }
                    >
                      <option value="viewer">Viewer</option>
                      <option value="analyst">Analyst</option>
                      <option value="admin">Admin</option>
                    </select>
                  </td>
                  <td>{user.is_active ? "Active" : "Inactive"}</td>
                  <td>
                    <div className="row-actions">
                      <button type="button" onClick={() => void toggleActive(user)}>
                        {user.is_active ? "Deactivate" : "Activate"}
                      </button>
                      <button type="button" onClick={() => setResetTarget(user)}>
                        Reset password
                      </button>
                      <button type="button" onClick={() => void inspectSessions(user)}>
                        Sessions
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {sessions && (
        <div className="modal-backdrop" onMouseDown={() => setSessions(null)}>
          <section
            ref={dialogRef}
            className="alert-dialog session-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="session-dialog-title"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <h2 id="session-dialog-title">Sessions for {sessions.user.username}</h2>
            <button
              className="dialog-close"
              type="button"
              aria-label="Close sessions"
              onClick={() => setSessions(null)}
            >×</button>
            {sessions.values.map((session) => (
              <p key={session.id}>
                #{session.id} · {session.ip_address} · {session.user_agent}
              </p>
            ))}
            {!sessions.values.length && <p>No active sessions.</p>}
            <button
              className="danger-button"
              type="button"
              onClick={() => void revokeAll(sessions.user)}
            >
              Revoke all sessions
            </button>
          </section>
        </div>
      )}
      {resetTarget && (
        <div className="modal-backdrop" onMouseDown={() => setResetTarget(null)}>
          <section
            ref={dialogRef}
            className="alert-dialog session-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="reset-dialog-title"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <h2 id="reset-dialog-title">
              Reset password for {resetTarget.username}
            </h2>
            <button
              className="dialog-close"
              type="button"
              aria-label="Close password reset"
              onClick={() => {
                setResetPasswordValue("");
                setResetTarget(null);
              }}
            >×</button>
            <form onSubmit={applyPasswordReset} noValidate>
              <label>
                <span>New password</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  maxLength={256}
                  value={resetPasswordValue}
                  onChange={(event) => setResetPasswordValue(event.target.value)}
                  autoFocus
                />
              </label>
              <button className="danger-button" type="submit">
                Reset password and revoke sessions
              </button>
            </form>
          </section>
        </div>
      )}
      <span className="sr-only">Signed in as {currentUser.username}</span>
    </section>
  );
}
