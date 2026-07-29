import { useCallback, useEffect, useState } from "react";

import { Notification } from "./components/Notification";
import { Sidebar } from "./components/Sidebar";
import { TopHeader } from "./components/TopHeader";
import { AlertsPage } from "./pages/AlertsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { EventsPage } from "./pages/EventsPage";
import { ImportLogsPage } from "./pages/ImportLogsPage";
import { getErrorMessage, getHealth, runDetections } from "./services/api";
import type { NotificationMessage, PageName } from "./types";
import "./styles.css";

export default function App() {
  const [page, setPage] = useState<PageName>("dashboard");
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [runningDetections, setRunningDetections] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const [notification, setNotification] = useState<NotificationMessage | null>(null);

  const checkHealth = useCallback(async () => {
    try {
      await getHealth();
      setApiOnline(true);
    } catch {
      setApiOnline(false);
    }
  }, []);

  useEffect(() => {
    void checkHealth();
  }, [checkHealth]);

  async function handleRunDetections() {
    setRunningDetections(true);
    try {
      const result = await runDetections();
      setApiOnline(true);
      setRefreshToken((current) => current + 1);
      setNotification({
        id: Date.now(),
        type: "success",
        message: `Detection run complete: ${result.detected_count} detected, ${result.inserted_count} new alerts stored.`,
      });
    } catch (requestError) {
      setApiOnline(false);
      setNotification({
        id: Date.now(),
        type: "error",
        message: getErrorMessage(requestError),
      });
    } finally {
      setRunningDetections(false);
    }
  }

  function handleImportCompleted() {
    setApiOnline(true);
    setRefreshToken((current) => current + 1);
  }

  return (
    <div className="app-shell">
      <Sidebar activePage={page} onNavigate={setPage} />
      <div className="workspace">
        <TopHeader
          page={page}
          apiOnline={apiOnline}
          detectionRunning={runningDetections}
          onRunDetections={() => void handleRunDetections()}
        />
        <main className="main-content">
          {page === "dashboard" && (
            <DashboardPage refreshToken={refreshToken} onNavigate={setPage} />
          )}
          {page === "alerts" && (
            <AlertsPage refreshToken={refreshToken} onNotify={setNotification} />
          )}
          {page === "events" && <EventsPage refreshToken={refreshToken} />}
          {page === "imports" && (
            <ImportLogsPage
              refreshToken={refreshToken}
              onImported={handleImportCompleted}
              onNavigate={setPage}
              onNotify={setNotification}
            />
          )}
        </main>
      </div>
      <Notification notification={notification} onDismiss={() => setNotification(null)} />
    </div>
  );
}
