interface PageFeedbackProps {
  loading?: boolean;
  error?: string | null;
  empty?: boolean;
  emptyTitle?: string;
  emptyMessage?: string;
  onRetry?: () => void;
}

export function PageFeedback({
  loading,
  error,
  empty,
  emptyTitle = "No results",
  emptyMessage = "No records match the current view.",
  onRetry
}: PageFeedbackProps) {
  if (loading) {
    return (
      <div className="loading-state" role="status">
        <span className="spinner" aria-hidden="true" />
        Loading investigation data…
      </div>
    );
  }
  if (error) {
    return (
      <div className="error-state" role="alert">
        <strong>Data unavailable</strong>
        <p>{error}</p>
        {onRetry && (
          <button className="secondary-button" type="button" onClick={onRetry}>
            Try again
          </button>
        )}
      </div>
    );
  }
  if (empty) {
    return (
      <div className="empty-state">
        <span className="empty-symbol" aria-hidden="true">
          0
        </span>
        <strong>{emptyTitle}</strong>
        <p>{emptyMessage}</p>
      </div>
    );
  }
  return null;
}
