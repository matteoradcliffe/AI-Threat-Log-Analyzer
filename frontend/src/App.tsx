import { useCallback, useEffect, useState } from "react";

import { Notification } from "./components/Notification";
import { Sidebar } from "./components/Sidebar";
import { TopHeader } from "./components/TopHeader";
import { AccountPage } from "./pages/AccountPage";
import { AlertsPage } from "./pages/AlertsPage";
import { AuditLogPage } from "./pages/AuditLogPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EventsPage } from "./pages/EventsPage";
import { ImportLogsPage } from "./pages/ImportLogsPage";
import { LoginPage } from "./pages/LoginPage";
import { UsersPage } from "./pages/UsersPage";
import {
  ApiRequestError,
  clearAuthMemory,
  getCurrentUser,
  getErrorMessage,
  getHealth,
  logout,
  runDetections,
  setUnauthorizedHandler
} from "./services/api";
import type { CurrentUser, NotificationMessage, PageName } from "./types";
import "./styles.css";

const PAGE_PATHS: Record<PageName, string> = {
  dashboard: "/",
  alerts: "/alerts",
  events: "/events",
  imports: "/imports",
  account: "/account",
  users: "/admin/users",
  audit: "/admin/audit"
};

function pageFromPath(pathname: string): PageName {
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  const match = Object.entries(PAGE_PATHS).find(([, path]) => path === normalized);
  return match ? (match[0] as PageName) : "dashboard";
}

function canOpenPage(user: CurrentUser, page: PageName): boolean {
  if (page === "users" || page === "audit") return user.role === "admin";
  return true;
}

export default function App() {
  const [page, setPage] = useState<PageName>(() =>
    pageFromPath(window.location.pathname)
  );
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [runningDetections, setRunningDetections] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const [notification, setNotification] = useState<NotificationMessage | null>(null);

  const signedOut = useCallback((notice: string) => {
    clearAuthMemory();
    setUser(null);
    setAuthNotice(notice);
    setCheckingAuth(false);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => signedOut("Your session expired. Sign in again."));
    return () => setUnauthorizedHandler(null);
  }, [signedOut]);

  useEffect(() => {
    async function bootstrap() {
      try {
        await getHealth();
        setApiOnline(true);
      } catch {
        setApiOnline(false);
      }
      try {
        const currentUser = await getCurrentUser();
        setUser(currentUser);
      } catch (error) {
        if (!(error instanceof ApiRequestError) || error.status !== 401) {
          setAuthNotice(getErrorMessage(error));
        }
      } finally {
        setCheckingAuth(false);
      }
    }
    void bootstrap();
  }, []);

  useEffect(() => {
    const onPopState = () => setPage(pageFromPath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((nextPage: PageName) => {
    const path = PAGE_PATHS[nextPage];
    if (window.location.pathname !== path) {
      window.history.pushState({}, "", path);
    }
    setPage(nextPage);
  }, []);

  function handleAuthenticated(currentUser: CurrentUser) {
    setUser(currentUser);
    setAuthNotice(null);
    setApiOnline(true);
    if (!canOpenPage(currentUser, page)) {
      window.history.replaceState({}, "", "/");
      setPage("dashboard");
    }
  }

  async function handleLogout() {
    try {
      await logout();
    } catch (error) {
      if (!(error instanceof ApiRequestError) || error.status !== 401) {
        setNotification({
          id: Date.now(),
          type: "error",
          message: getErrorMessage(error)
        });
        return;
      }
    }
    signedOut("You signed out.");
  }

  async function handleRunDetections() {
    setRunningDetections(true);
    try {
      const result = await runDetections();
      setApiOnline(true);
      setRefreshToken((current) => current + 1);
      setNotification({
        id: Date.now(),
        type: "success",
        message: `Detection run complete: ${result.detected_count} detected, ${result.inserted_count} new alerts stored.`
      });
    } catch (requestError) {
      if (!(requestError instanceof ApiRequestError) || requestError.status === undefined) {
        setApiOnline(false);
      }
      setNotification({
        id: Date.now(),
        type: "error",
        message: getErrorMessage(requestError)
      });
    } finally {
      setRunningDetections(false);
    }
  }

  function handleImportCompleted() {
    setApiOnline(true);
    setRefreshToken((current) => current + 1);
  }

  if (checkingAuth) {
    return <main className="auth-loading" role="status">Checking secure session…</main>;
  }

  if (!user) {
    return <LoginPage notice={authNotice} onAuthenticated={handleAuthenticated} />;
  }

  const canRunDetections = user.permissions.includes("run_detections");
  const canMutateAlerts = user.permissions.includes("generate_summaries");
  const canTriageAlerts = user.permissions.includes("triage_alerts");
  const canUpload = user.permissions.includes("upload_logs");
  const accessDenied = !canOpenPage(user, page);

  return (
    <div className="app-shell">
      <Sidebar activePage={page} user={user} onNavigate={navigate} />
      <div className="workspace">
        <TopHeader
          page={page}
          user={user}
          apiOnline={apiOnline}
          detectionRunning={runningDetections}
          canRunDetections={canRunDetections}
          onRunDetections={() => void handleRunDetections()}
          onAccount={() => navigate("account")}
          onLogout={() => void handleLogout()}
        />
        <main className="main-content">
          {accessDenied ? (
            <section className="page-feedback" role="alert">
              <h2>Access denied</h2>
              <p>Your role does not permit access to this page.</p>
              <button type="button" onClick={() => navigate("dashboard")}>
                Return to dashboard
              </button>
            </section>
          ) : (
            <>
              {page === "dashboard" && (
                <DashboardPage refreshToken={refreshToken} onNavigate={navigate} />
              )}
              {page === "alerts" && (
                <AlertsPage
                  refreshToken={refreshToken}
                  canGenerate={canMutateAlerts}
                  canTriage={canTriageAlerts}
                  onNotify={setNotification}
                />
              )}
              {page === "events" && <EventsPage refreshToken={refreshToken} />}
              {page === "imports" && (
                <ImportLogsPage
                  refreshToken={refreshToken}
                  canUpload={canUpload}
                  onImported={handleImportCompleted}
                  onNavigate={navigate}
                  onNotify={setNotification}
                />
              )}
              {page === "account" && (
                <AccountPage
                  user={user}
                  onSignedOut={signedOut}
                  onNotify={setNotification}
                />
              )}
              {page === "users" && (
                <UsersPage currentUser={user} onNotify={setNotification} />
              )}
              {page === "audit" && <AuditLogPage />}
            </>
          )}
        </main>
      </div>
      <Notification
        notification={notification}
        onDismiss={() => setNotification(null)}
      />
    </div>
  );
}
