import {
  ChangeEvent,
  DragEvent,
  useCallback,
  useEffect,
  useRef,
  useState
} from "react";

import { PageFeedback } from "../components/PageFeedback";
import {
  getErrorMessage,
  getImport,
  getImports,
  uploadLog
} from "../services/api";
import type {
  LogImport,
  NotificationMessage,
  PageName
} from "../types";
import { formatDate } from "../utils/format";

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

interface ImportLogsPageProps {
  refreshToken: number;
  canUpload: boolean;
  onImported: () => void;
  onNavigate: (page: PageName) => void;
  onNotify: (notification: NotificationMessage) => void;
}

function fileValidationMessage(file: File): string | null {
  const extension = file.name.toLowerCase().split(".").pop();
  if (extension !== "log" && extension !== "txt") {
    return "Choose a .log or .txt SSH authentication log.";
  }
  if (file.size === 0) return "The selected file is empty.";
  if (file.size > MAX_UPLOAD_BYTES) return "The selected file exceeds 10 MB.";
  return null;
}

function formatBytes(value: number): string {
  if (value < 1024) return `${value} bytes`;
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  return `${(value / 1024).toFixed(1)} KB`;
}

export function ImportLogsPage({
  refreshToken,
  canUpload,
  onImported,
  onNavigate,
  onNotify
}: ImportLogsPageProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [runDetections, setRunDetections] = useState(true);
  const [year, setYear] = useState(2026);
  const [processing, setProcessing] = useState(false);
  const [validationError, setValidationError] = useState("");
  const [result, setResult] = useState<LogImport | null>(null);
  const [history, setHistory] = useState<LogImport[]>([]);
  const [selectedImport, setSelectedImport] = useState<LogImport | null>(null);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [dragActive, setDragActive] = useState(false);

  const loadHistory = useCallback(async () => {
    setHistoryLoading(true);
    setHistoryError("");
    try {
      setHistory(await getImports());
    } catch (error) {
      setHistoryError(getErrorMessage(error));
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory, refreshToken]);

  function chooseFile(file: File | undefined) {
    if (!file) return;
    const message = fileValidationMessage(file);
    setValidationError(message ?? "");
    setSelectedFile(message ? null : file);
    setResult(null);
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    chooseFile(event.target.files?.[0]);
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragActive(false);
    chooseFile(event.dataTransfer.files[0]);
  }

  async function submitImport() {
    if (!selectedFile) {
      setValidationError("Select a log file before uploading.");
      return;
    }
    setProcessing(true);
    setValidationError("");
    try {
      const imported = await uploadLog(selectedFile, runDetections, year);
      setResult(imported);
      setSelectedImport(imported);
      await loadHistory();
      onImported();
      onNotify({
        id: Date.now(),
        type: "success",
        message: `Import complete: ${imported.inserted_events} new events, ${imported.duplicate_events} duplicates.`
      });
    } catch (error) {
      const message = getErrorMessage(error);
      setValidationError(message);
      onNotify({ id: Date.now(), type: "error", message });
    } finally {
      setProcessing(false);
    }
  }

  async function openImport(item: LogImport) {
    try {
      setSelectedImport(await getImport(item.id));
    } catch (error) {
      setHistoryError(getErrorMessage(error));
    }
  }

  const resultCards = result
    ? [
        ["Total lines", result.total_lines],
        ["Parsed lines", result.parsed_lines],
        ["Rejected lines", result.rejected_lines],
        ["New events", result.inserted_events],
        ["Duplicate events", result.duplicate_events],
        ["New alerts", result.alerts_inserted]
      ]
    : [];

  return (
    <section className="page-section" aria-labelledby="imports-heading">
      <div className="section-heading">
        <div>
          <p className="page-eyebrow">Evidence ingestion</p>
          <h2 id="imports-heading">Import Logs</h2>
          <p>Upload UTF-8 OpenSSH authentication logs and track every result.</p>
        </div>
        <span className="result-count">.log and .txt · 10 MB maximum</span>
      </div>

      {canUpload ? <div className="import-layout">
        <article className="import-card">
          <div
            className={`drop-zone ${dragActive ? "drag-active" : ""}`}
            onDragEnter={(event) => {
              event.preventDefault();
              setDragActive(true);
            }}
            onDragOver={(event) => event.preventDefault()}
            onDragLeave={() => setDragActive(false)}
            onDrop={onDrop}
          >
            <strong>Drop an SSH authentication log here</strong>
            <span>UTF-8 or UTF-8 with BOM; .log and .txt only</span>
            <button
              className="secondary-button"
              type="button"
              onClick={() => inputRef.current?.click()}
            >
              Choose file
            </button>
            <input
              ref={inputRef}
              className="visually-hidden"
              type="file"
              accept=".log,.txt,text/plain"
              onChange={onFileChange}
              aria-label="Authentication log file"
            />
          </div>

          {selectedFile && (
            <div className="selected-file">
              <div>
                <strong>{selectedFile.name}</strong>
                <span>{formatBytes(selectedFile.size)}</span>
              </div>
              <button type="button" onClick={() => setSelectedFile(null)}>
                Remove
              </button>
            </div>
          )}

          <div className="import-options">
            <label className="checkbox-field">
              <input
                type="checkbox"
                checked={runDetections}
                onChange={(event) => setRunDetections(event.target.checked)}
              />
              Run detections after import
            </label>
            <label>
              <span>Syslog year</span>
              <input
                type="number"
                min="1"
                max="9999"
                value={year}
                onChange={(event) => setYear(Number(event.target.value))}
              />
            </label>
          </div>

          {validationError && (
            <div className="inline-error" role="alert">
              {validationError}
            </div>
          )}

          <button
            className="primary-button upload-button"
            type="button"
            disabled={processing || !selectedFile}
            onClick={() => void submitImport()}
          >
            {processing ? "Processing upload..." : "Upload and import"}
          </button>
        </article>

        <article className="import-card result-panel">
          <div className="section-heading compact">
            <div>
              <span className="page-eyebrow">Latest result</span>
              <h3>Import summary</h3>
            </div>
          </div>
          {result ? (
            <>
              <div className="import-result-grid">
                {resultCards.map(([label, value]) => (
                  <div key={label}>
                    <span>{label}</span>
                    <strong>{value}</strong>
                  </div>
                ))}
              </div>
              <p>
                Detections were {result.detections_run ? "run" : "not run"}.
                Status: <strong>{result.status}</strong>.
              </p>
              <div className="summary-actions">
                <button type="button" onClick={() => onNavigate("events")}>
                  Open Events
                </button>
                <button type="button" onClick={() => onNavigate("alerts")}>
                  Open Alerts
                </button>
              </div>
            </>
          ) : (
            <p className="summary-empty">
              Select and upload a log to see parsing, duplicate, and alert counts.
            </p>
          )}
        </article>
      </div> : (
        <div className="inline-notice">
          Your Viewer role can inspect import history, but only Analysts and
          Admins can upload logs.
        </div>
      )}

      <article className="table-card import-history">
        <div className="section-heading compact">
          <div>
            <span className="page-eyebrow">Audit trail</span>
            <h3>Import history</h3>
          </div>
          <button type="button" onClick={() => void loadHistory()}>
            Refresh
          </button>
        </div>
        {historyLoading || historyError ? (
          <PageFeedback
            loading={historyLoading}
            error={historyError}
            onRetry={() => void loadHistory()}
          />
        ) : history.length === 0 ? (
          <p className="summary-empty">No log imports have been recorded.</p>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Import time</th>
                  <th>Filename</th>
                  <th>Status</th>
                  <th>Total lines</th>
                  <th>New events</th>
                  <th>Duplicates</th>
                  <th>Rejected</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr
                    key={item.id}
                    className="clickable-row"
                    tabIndex={0}
                    onClick={() => void openImport(item)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        void openImport(item);
                      }
                    }}
                    aria-label={`Open import ${item.id}`}
                  >
                    <td>{formatDate(item.imported_at)}</td>
                    <td className="primary-cell">{item.original_filename}</td>
                    <td>{item.status}</td>
                    <td>{item.total_lines}</td>
                    <td>{item.inserted_events}</td>
                    <td>{item.duplicate_events}</td>
                    <td>{item.rejected_lines}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>

      {selectedImport && (
        <article className="import-card import-detail">
          <div className="section-heading compact">
            <div>
              <span className="page-eyebrow">Import #{selectedImport.id}</span>
              <h3>{selectedImport.original_filename}</h3>
            </div>
            <button type="button" onClick={() => setSelectedImport(null)}>
              Close details
            </button>
          </div>
          <p>
            SHA-256: <code>{selectedImport.file_hash.slice(0, 16)}…</code>
          </p>
          {selectedImport.error_message && (
            <div className="inline-error">{selectedImport.error_message}</div>
          )}
          {selectedImport.errors?.length ? (
            <div className="rejected-lines">
              <h4>Rejected lines</h4>
              {selectedImport.errors.map((error) => (
                <div key={error.id}>
                  <strong>
                    Line {error.line_number}: {error.reason}
                  </strong>
                  <code>{error.raw_line || "(blank line)"}</code>
                </div>
              ))}
            </div>
          ) : (
            <p className="summary-empty">No rejected lines.</p>
          )}
        </article>
      )}
    </section>
  );
}
