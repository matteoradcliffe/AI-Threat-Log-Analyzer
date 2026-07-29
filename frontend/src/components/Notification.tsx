import { useEffect } from "react";
import type { NotificationMessage } from "../types";

interface NotificationProps {
  notification: NotificationMessage | null;
  onDismiss: () => void;
}

export function Notification({
  notification,
  onDismiss
}: NotificationProps) {
  useEffect(() => {
    if (!notification) return;
    const timeout = window.setTimeout(onDismiss, 6000);
    return () => window.clearTimeout(timeout);
  }, [notification, onDismiss]);

  if (!notification) return null;
  return (
    <div
      className={`notification ${notification.type}`}
      role={notification.type === "error" ? "alert" : "status"}
    >
      <span>{notification.message}</span>
      <button type="button" onClick={onDismiss} aria-label="Dismiss notification">
        Close
      </button>
    </div>
  );
}
