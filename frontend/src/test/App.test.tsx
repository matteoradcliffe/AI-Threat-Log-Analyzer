import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "../App";
import {
  alertFixture,
  auditFixture,
  currentUserFixture,
  enrichmentFixture,
  eventFixture,
  importFixture,
  statsFixture,
  summaryFixture,
  sessionFixture,
} from "./fixtures";

const apiMocks = vi.hoisted(() => ({
  ApiRequestError: class ApiRequestError extends Error {
    status?: number;

    constructor(message: string, status?: number) {
      super(message);
      this.status = status;
    }
  },
  setUnauthorizedHandler: vi.fn(),
  clearAuthMemory: vi.fn(),
  getCurrentUser: vi.fn(),
  login: vi.fn(),
  logout: vi.fn(),
  changePassword: vi.fn(),
  getSessions: vi.fn(),
  revokeSession: vi.fn(),
  getUsers: vi.fn(),
  createUser: vi.fn(),
  updateUser: vi.fn(),
  setUserActive: vi.fn(),
  resetUserPassword: vi.fn(),
  getUserSessions: vi.fn(),
  revokeUserSessions: vi.fn(),
  getAuditEvents: vi.fn(),
  getHealth: vi.fn(),
  getStats: vi.fn(),
  getEvents: vi.fn(),
  getEvent: vi.fn(),
  getAlerts: vi.fn(),
  getAlert: vi.fn(),
  updateAlertWorkflow: vi.fn(),
  updateAlertsWorkflow: vi.fn(),
  addAlertNote: vi.fn(),
  exportAlerts: vi.fn(),
  runDetections: vi.fn(),
  generateSummary: vi.fn(),
  generateEnrichment: vi.fn(),
  uploadLog: vi.fn(),
  getImports: vi.fn(),
  getImport: vi.fn(),
  getErrorMessage: (error: unknown) =>
    error instanceof Error ? error.message : "Unexpected API error.",
}));

vi.mock("../services/api", () => apiMocks);

async function renderAuthenticatedApp() {
  render(<App />);
  await screen.findByRole("button", { name: "Events" });
}

beforeEach(() => {
  vi.clearAllMocks();
  window.history.replaceState({}, "", "/");
  apiMocks.getHealth.mockResolvedValue({ status: "ok" });
  apiMocks.getCurrentUser.mockResolvedValue(currentUserFixture);
  apiMocks.login.mockResolvedValue(currentUserFixture);
  apiMocks.logout.mockResolvedValue(undefined);
  apiMocks.changePassword.mockResolvedValue(undefined);
  apiMocks.getSessions.mockResolvedValue([sessionFixture]);
  apiMocks.revokeSession.mockResolvedValue({ revoked: true });
  apiMocks.getUsers.mockResolvedValue([currentUserFixture]);
  apiMocks.createUser.mockResolvedValue(currentUserFixture);
  apiMocks.updateUser.mockResolvedValue(currentUserFixture);
  apiMocks.setUserActive.mockResolvedValue(currentUserFixture);
  apiMocks.resetUserPassword.mockResolvedValue({
    password_reset: true,
    sessions_revoked: 1,
  });
  apiMocks.getUserSessions.mockResolvedValue([sessionFixture]);
  apiMocks.revokeUserSessions.mockResolvedValue({ sessions_revoked: 1 });
  apiMocks.getAuditEvents.mockResolvedValue([auditFixture]);
  apiMocks.getStats.mockResolvedValue(statsFixture);
  apiMocks.getAlerts.mockResolvedValue([alertFixture]);
  apiMocks.getAlert.mockResolvedValue(alertFixture);
  apiMocks.updateAlertWorkflow.mockResolvedValue(alertFixture);
  apiMocks.updateAlertsWorkflow.mockResolvedValue([alertFixture]);
  apiMocks.addAlertNote.mockResolvedValue({
    id: 1,
    alert_id: 1,
    author_user_id: 1,
    author_username: "admin",
    body: "Investigated",
    created_at: "2026-07-30T12:00:00Z"
  });
  apiMocks.exportAlerts.mockResolvedValue(new Blob(["id,status\n1,open\n"]));
  apiMocks.getEvents.mockResolvedValue([eventFixture]);
  apiMocks.runDetections.mockResolvedValue({
    detected_count: 4,
    inserted_count: 2,
    detected_by_type: { ssh_brute_force: 4 },
  });
  apiMocks.generateSummary.mockResolvedValue(summaryFixture);
  apiMocks.generateEnrichment.mockResolvedValue(enrichmentFixture);
  apiMocks.uploadLog.mockResolvedValue(importFixture);
  apiMocks.getImports.mockResolvedValue([importFixture]);
  apiMocks.getImport.mockResolvedValue(importFixture);
});

describe("dashboard", () => {
  it("restores direct routes and keeps browser history in sync", async () => {
    window.history.replaceState({}, "", "/events");
    const user = userEvent.setup();
    await renderAuthenticatedApp();

    expect(await screen.findByRole("heading", { name: "Events" }))
      .toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Events" }))
      .toHaveAttribute("aria-current", "page");

    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    expect(window.location.pathname).toBe("/imports");
    expect(await screen.findByRole("heading", { name: "Import Logs" }))
      .toBeInTheDocument();

    window.history.replaceState({}, "", "/alerts");
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(await screen.findByRole("heading", { name: "Alerts" }))
      .toBeInTheDocument();
  });

  it("renders dashboard statistics", async () => {
    await renderAuthenticatedApp();

    expect(await screen.findByText("42")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
    expect(screen.getByText("36")).toBeInTheDocument();
    expect(screen.getByText("6")).toBeInTheDocument();
    expect(screen.getByText("Most active source IPs")).toBeInTheDocument();
  });

  it("shows the API unavailable state without exposing a traceback", async () => {
    apiMocks.getHealth.mockRejectedValue(new Error("Connection refused"));
    apiMocks.getStats.mockRejectedValue(
      new Error("API unavailable. Start the Flask service and try again."),
    );

    await renderAuthenticatedApp();

    expect(await screen.findByText("API unavailable")).toBeInTheDocument();
    expect(
      screen.getByText("API unavailable. Start the Flask service and try again."),
    ).toBeInTheDocument();
  });

  it("shows loading and empty states", async () => {
    apiMocks.getStats.mockReturnValue(new Promise(() => undefined));
    await renderAuthenticatedApp();
    expect(screen.getByRole("status")).toHaveTextContent("Loading investigation data");

    const user = userEvent.setup();
    apiMocks.getAlerts.mockResolvedValue([]);
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    expect(await screen.findByText("No alerts found")).toBeInTheDocument();
  });
});

describe("alert investigations", () => {
  it("renders and filters the alert table", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));

    expect(await screen.findByText("SSH Brute Force")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.10")).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText("Severity"), "high");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));

    await waitFor(() =>
      expect(apiMocks.getAlerts).toHaveBeenLastCalledWith(
        expect.objectContaining({ severity: "high" }),
      ),
    );
  });

  it("opens an accessible alert details dialog", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");

    await user.click(screen.getByRole("row", { name: "Open alert 1" }));

    const dialog = screen.getByRole("dialog", { name: "Possible SSH brute force" });
    expect(within(dialog).getByText("alice")).toBeInTheDocument();
    expect(within(dialog).getByText("Observed rule evidence")).toBeInTheDocument();
    expect(
      within(dialog).getByText(/No enrichment has been generated/)
    ).toBeInTheDocument();
  });

  it("updates workflow, assigns an analyst, and adds an immutable note", async () => {
    const user = userEvent.setup();
    const updatedAlert = {
      ...alertFixture,
      status: "resolved" as const,
      disposition: "true_positive" as const,
      assigned_to: "soc-analyst",
      resolved_at: "2026-07-30T12:00:00Z",
      notes: [
        {
          id: 4,
          alert_id: 1,
          author_user_id: 1,
          author_username: "admin",
          body: "Confirmed against the firewall logs.",
          created_at: "2026-07-30T12:01:00Z"
        }
      ]
    };
    apiMocks.getAlert.mockResolvedValue(updatedAlert);
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await user.click(
      await screen.findByRole("row", { name: "Open alert 1" })
    );

    const dialog = screen.getByRole("dialog", {
      name: "Possible SSH brute force"
    });
    await user.selectOptions(within(dialog).getByLabelText("Status"), "resolved");
    await user.selectOptions(
      within(dialog).getByLabelText("Disposition"),
      "true_positive"
    );
    await user.type(
      within(dialog).getByLabelText("Assign to username"),
      "soc-analyst"
    );
    await user.click(within(dialog).getByRole("button", { name: "Save workflow" }));

    expect(apiMocks.updateAlertWorkflow).toHaveBeenCalledWith(1, {
      status: "resolved",
      disposition: "true_positive",
      assigned_to: "soc-analyst"
    });
    expect(
      await within(dialog).findByText("Confirmed against the firewall logs.")
    ).toBeInTheDocument();

    await user.type(
      within(dialog).getByLabelText("Add an immutable note"),
      "Confirmed against the firewall logs."
    );
    await user.click(within(dialog).getByRole("button", { name: "Add note" }));
    expect(apiMocks.addAlertNote).toHaveBeenCalledWith(
      1,
      "Confirmed against the firewall logs."
    );
  });

  it("bulk-triages selected alerts", async () => {
    const user = userEvent.setup();
    const updated = {
      ...alertFixture,
      status: "investigating" as const,
      assigned_to: "soc-analyst"
    };
    apiMocks.updateAlertsWorkflow.mockResolvedValue([updated]);
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await user.click(await screen.findByLabelText("Select alert 1"));
    await user.type(screen.getByLabelText("Bulk assignee"), "soc-analyst");
    await user.click(screen.getByRole("button", { name: "Apply triage" }));

    expect(apiMocks.updateAlertsWorkflow).toHaveBeenCalledWith([1], {
      status: "investigating",
      disposition: null,
      assigned_to: "soc-analyst"
    });
    expect(await screen.findByText("1 alert updated.")).toBeInTheDocument();
  });

  it("opens from the keyboard, traps focus, and restores the alert row", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    const row = await screen.findByRole("row", { name: "Open alert 1" });
    row.focus();
    await user.keyboard("{Enter}");

    const close = screen.getByRole("button", { name: "Close alert details" });
    expect(close).toHaveFocus();
    await user.keyboard("{Shift>}{Tab}{/Shift}");
    expect(document.activeElement).not.toBe(document.body);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(row).toHaveFocus();
  });

  it("generates and displays a local summary", async () => {
    const user = userEvent.setup();
    apiMocks.getAlert.mockResolvedValue({
      ...alertFixture,
      summary: summaryFixture,
    });
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");
    await user.click(screen.getByRole("row", { name: "Open alert 1" }));
    await user.click(screen.getByRole("button", { name: "Generate local summary" }));

    expect(apiMocks.generateSummary).toHaveBeenCalledWith(1, false);
    expect(await screen.findByText(summaryFixture.summary)).toBeInTheDocument();
  });

  it("displays a safe AI configuration error from the API", async () => {
    const user = userEvent.setup();
    apiMocks.generateSummary.mockRejectedValue(
      new Error("AI configuration is missing. Set AI_PROVIDER, AI_MODEL, and AI_API_KEY."),
    );
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");
    await user.click(screen.getByRole("row", { name: "Open alert 1" }));
    await user.click(screen.getByRole("button", { name: "Generate AI summary" }));

    expect(
      await screen.findAllByText(
        "AI configuration is missing. Set AI_PROVIDER, AI_MODEL, and AI_API_KEY.",
      ),
    ).toHaveLength(2);
  });

  it("generates local enrichment and displays mappings and source evidence", async () => {
    const user = userEvent.setup();
    apiMocks.getAlert.mockResolvedValue({
      ...alertFixture,
      enrichment: enrichmentFixture,
    });
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");
    await user.click(screen.getByRole("row", { name: "Open alert 1" }));
    await user.click(
      screen.getByRole("button", { name: "Generate local enrichment" })
    );

    expect(apiMocks.generateEnrichment).toHaveBeenCalledWith(1, false);
    expect(await screen.findByText("T1110 Brute Force")).toBeInTheDocument();
    expect(screen.getByText(/Related behavior; not a proven/)).toBeInTheDocument();
    expect(screen.getAllByText(/MITRE ATT&CK/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Score 2.451000/)).toBeInTheDocument();
    expect(screen.getByText("MITRE attribution")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Open official source" })
    ).toHaveAttribute("href", "https://attack.mitre.org/techniques/T1110/");
  });

  it("renders unsafe enrichment URLs as text without links", async () => {
    const user = userEvent.setup();
    const unsafeEnrichment = {
      ...enrichmentFixture,
      mitre_techniques: enrichmentFixture.mitre_techniques.map((item) => ({
        ...item,
        source_url: "javascript:alert(1)",
      })),
      citations: enrichmentFixture.citations.map((item) => ({
        ...item,
        source_url: "file:///etc/passwd",
      })),
    };
    apiMocks.getAlerts.mockResolvedValue([
      { ...alertFixture, enrichment: unsafeEnrichment },
    ]);
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await user.click(await screen.findByRole("row", { name: "Open alert 1" }));

    expect(screen.getByText("T1110 Brute Force")).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "Open official source" }),
    ).not.toBeInTheDocument();
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it("shows the enrichment loading state", async () => {
    const user = userEvent.setup();
    apiMocks.generateEnrichment.mockReturnValue(new Promise(() => undefined));
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");
    await user.click(screen.getByRole("row", { name: "Open alert 1" }));
    await user.click(
      screen.getByRole("button", { name: "Generate local enrichment" })
    );
    expect(
      screen.getByRole("button", { name: "Retrieving local guidance..." })
    ).toBeDisabled();
  });

  it("shows a safe AI enrichment configuration error", async () => {
    const user = userEvent.setup();
    apiMocks.generateEnrichment.mockRejectedValue(
      new Error("Missing AI configuration: AI_PROVIDER, AI_MODEL, AI_API_KEY.")
    );
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await screen.findByText("SSH Brute Force");
    await user.click(screen.getByRole("row", { name: "Open alert 1" }));
    await user.click(
      screen.getByRole("button", { name: "Generate AI enrichment" })
    );
    expect(
      await screen.findAllByText(
        "Missing AI configuration: AI_PROVIDER, AI_MODEL, AI_API_KEY."
      )
    ).toHaveLength(2);
  });
});

describe("log imports", () => {
  it("selects and uploads a log, then shows results and history", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    expect(await screen.findByText("Import history")).toBeInTheDocument();
    expect(screen.getByText("mixed_auth.log")).toBeInTheDocument();

    const file = new File(["valid log content"], "valid_auth.log", {
      type: "text/plain",
    });
    await user.upload(screen.getByLabelText("Authentication log file"), file);
    expect(screen.getByText("valid_auth.log")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Upload and import" }));

    expect(apiMocks.uploadLog).toHaveBeenCalledWith(file, true, 2026);
    expect(await screen.findByText("Import complete: 2 new events, 0 duplicates."))
      .toBeInTheDocument();
    expect(
      screen.getByText(/Detections were/, { selector: ".result-panel p" }),
    ).toHaveTextContent("Detections were run.");
    expect(screen.getByRole("button", { name: "Open Events" })).toBeInTheDocument();
    expect(apiMocks.getImports).toHaveBeenCalled();
  });

  it("honors detection opt-out and formats larger selected files", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    const file = new File([new Uint8Array(2 * 1024 * 1024)], "large-valid.log", {
      type: "text/plain",
    });
    await user.upload(screen.getByLabelText("Authentication log file"), file);
    expect(screen.getByText("2.0 MB")).toBeInTheDocument();
    await user.click(
      screen.getByRole("checkbox", { name: "Run detections after import" }),
    );
    await user.click(screen.getByRole("button", { name: "Upload and import" }));
    expect(apiMocks.uploadLog).toHaveBeenCalledWith(file, false, 2026);
  });

  it("supports drag and drop, processing state, and duplicate results", async () => {
    const user = userEvent.setup();
    const duplicate = {
      ...importFixture,
      inserted_events: 0,
      duplicate_events: 2,
    };
    let resolveUpload: (value: typeof duplicate) => void = () => undefined;
    apiMocks.uploadLog.mockReturnValue(
      new Promise((resolve) => {
        resolveUpload = resolve;
      }),
    );
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    const dropZone = screen
      .getByText("Drop an SSH authentication log here")
      .closest(".drop-zone");
    const file = new File(["log"], "duplicate_auth.log", { type: "text/plain" });
    fireEvent.drop(dropZone!, { dataTransfer: { files: [file] } });
    await user.click(screen.getByRole("button", { name: "Upload and import" }));
    expect(
      screen.getByRole("button", { name: "Processing upload..." }),
    ).toBeDisabled();
    resolveUpload(duplicate);
    expect(
      await screen.findByText("Import complete: 0 new events, 2 duplicates."),
    ).toBeInTheDocument();
  });

  it("validates extensions and size before uploading", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    const input = screen.getByLabelText("Authentication log file");
    fireEvent.change(input, {
      target: {
        files: [new File(["data"], "events.csv", { type: "text/csv" })],
      },
    });
    expect(
      screen.getByText("Choose a .log or .txt SSH authentication log."),
    ).toBeInTheDocument();

    const oversized = new File(["x"], "large.log", { type: "text/plain" });
    Object.defineProperty(oversized, "size", { value: 10 * 1024 * 1024 + 1 });
    fireEvent.change(input, { target: { files: [oversized] } });
    expect(screen.getByText("The selected file exceeds 10 MB.")).toBeInTheDocument();
    expect(apiMocks.uploadLog).not.toHaveBeenCalled();
  });

  it("shows rejected lines as text and handles API failures", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Import Logs" }));
    await user.click(screen.getByRole("row", { name: "Open import 21" }));
    expect(await screen.findByText(/Line 2:/)).toBeInTheDocument();
    expect(
      screen.getByText("<script>alert('not rendered')</script>"),
    ).toBeInTheDocument();
    expect(document.querySelectorAll("script")).toHaveLength(0);

    apiMocks.uploadLog.mockRejectedValue(new Error("API unavailable"));
    const file = new File(["log"], "valid.log", { type: "text/plain" });
    await user.upload(screen.getByLabelText("Authentication log file"), file);
    await user.click(screen.getByRole("button", { name: "Upload and import" }));
    expect(await screen.findAllByText("API unavailable")).toHaveLength(2);
  });
});

describe("event investigations and detection controls", () => {
  it("renders and filters the event table", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Events" }));

    expect(await screen.findByText("alice")).toBeInTheDocument();
    expect(screen.getByText("Failed Password")).toBeInTheDocument();
    expect(screen.getByText("No")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Source IP"), "198.51.100.4");
    await user.type(screen.getByLabelText("Username"), "root");
    await user.selectOptions(screen.getByLabelText("Event type"), "failed_password");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));

    await waitFor(() =>
      expect(apiMocks.getEvents).toHaveBeenLastCalledWith(
        expect.objectContaining({
          ip: "198.51.100.4",
          username: "root",
          event_type: "failed_password",
        }),
      ),
    );
  });

  it("rejects invalid event limits without making a request", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Events" }));
    await screen.findByText("alice");
    apiMocks.getEvents.mockClear();
    const limit = screen.getByRole("spinbutton", { name: "Limit" });
    await user.clear(limit);
    await user.type(limit, "0");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    expect(
      screen.getByText("Limit must be a whole number between 1 and 1000."),
    ).toBeInTheDocument();
    expect(apiMocks.getEvents).not.toHaveBeenCalled();
  });

  it("runs detections, reports counts, and refreshes dashboard data", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await screen.findByText("42");
    await user.click(screen.getByRole("button", { name: "Run detections" }));

    expect(
      await screen.findByText(
        "Detection run complete: 4 detected, 2 new alerts stored.",
      ),
    ).toBeInTheDocument();
    expect(apiMocks.runDetections).toHaveBeenCalledOnce();
    await waitFor(() => expect(apiMocks.getStats).toHaveBeenCalledTimes(2));
  });
});

describe("authentication and role-based interface", () => {
  it("signs in and restores a protected direct route", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/alerts");
    apiMocks.getCurrentUser.mockRejectedValue(
      new apiMocks.ApiRequestError("Authentication required", 401)
    );
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Sign in" }))
      .toBeInTheDocument();
    await user.type(screen.getByLabelText("Username"), "analyst");
    await user.type(screen.getByLabelText("Password"), "runtime-only-passphrase");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(apiMocks.login).toHaveBeenCalledWith(
      "analyst",
      "runtime-only-passphrase"
    );
    expect(await screen.findByRole("heading", { name: "Alerts" }))
      .toBeInTheDocument();
    expect(window.location.pathname).toBe("/alerts");
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
  });

  it("shows a generic login failure and clears the password field", async () => {
    const user = userEvent.setup();
    apiMocks.getCurrentUser.mockRejectedValue(
      new apiMocks.ApiRequestError("Authentication required", 401)
    );
    apiMocks.login.mockRejectedValue(
      new apiMocks.ApiRequestError("Invalid username or password.", 401)
    );
    render(<App />);
    await user.type(await screen.findByLabelText("Username"), "unknown");
    await user.type(screen.getByLabelText("Password"), "not-the-password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Invalid username or password."
    );
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });

  it("logs out and returns to the protected login page", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Sign out" }));

    expect(apiMocks.logout).toHaveBeenCalledOnce();
    expect(await screen.findByRole("heading", { name: "Sign in" }))
      .toBeInTheDocument();
    expect(screen.getByText("You signed out.")).toBeInTheDocument();
  });

  it("handles global session expiration once without a retry loop", async () => {
    await renderAuthenticatedApp();
    const registration = apiMocks.setUnauthorizedHandler.mock.calls.find(
      ([candidate]) => typeof candidate === "function"
    );
    expect(registration).toBeDefined();
    await act(async () => registration?.[0]());

    expect(await screen.findByRole("heading", { name: "Sign in" }))
      .toBeInTheDocument();
    expect(screen.getByText("Your session expired. Sign in again."))
      .toBeInTheDocument();
    expect(apiMocks.getCurrentUser).toHaveBeenCalledOnce();
  });

  it("keeps Viewer access read-only and rejects direct Admin navigation", async () => {
    const viewer = {
      ...currentUserFixture,
      id: 2,
      username: "viewer",
      display_name: "Read Only",
      role: "viewer" as const,
      permissions: [
        "view_dashboard",
        "view_events",
        "view_alerts",
        "view_imports",
        "manage_own_account"
      ]
    };
    window.history.replaceState({}, "", "/admin/users");
    apiMocks.getCurrentUser.mockResolvedValue(viewer);
    render(<App />);

    expect(await screen.findByRole("heading", { name: "Access denied" }))
      .toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Users" }))
      .not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run detections" }))
      .not.toBeInTheDocument();

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Alerts" }));
    await user.click(await screen.findByRole("row", { name: "Open alert 1" }));
    expect(screen.queryByRole("button", { name: "Generate local summary" }))
      .not.toBeInTheDocument();
  });

  it("shows Analyst mutations without Admin navigation", async () => {
    const analyst = {
      ...currentUserFixture,
      id: 3,
      username: "analyst",
      display_name: "Security Analyst",
      role: "analyst" as const,
      permissions: currentUserFixture.permissions.filter(
        (permission) =>
          !["manage_users", "manage_all_sessions", "view_audit_logs"].includes(
            permission
          )
      )
    };
    apiMocks.getCurrentUser.mockResolvedValue(analyst);
    await renderAuthenticatedApp();

    expect(screen.getByRole("button", { name: "Run detections" }))
      .toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Users" }))
      .not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Audit Log" }))
      .not.toBeInTheDocument();
  });

  it("changes a password and displays active sessions", async () => {
    const user = userEvent.setup();
    await renderAuthenticatedApp();
    await user.click(
      screen.getByRole("button", { name: "Open account for Administrator" })
    );
    expect(await screen.findByText("Current session")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Current password"), "old-runtime");
    await user.type(screen.getByLabelText("New password"), "new-runtime-passphrase");
    await user.type(
      screen.getByLabelText("Confirm new password"),
      "new-runtime-passphrase"
    );
    await user.click(screen.getByRole("button", { name: "Change password" }));

    expect(apiMocks.changePassword).toHaveBeenCalledWith(
      "old-runtime",
      "new-runtime-passphrase"
    );
    expect(await screen.findByText(/Password changed/)).toBeInTheDocument();
  });

  it("supports Admin user management with confirmation and password masking", async () => {
    const user = userEvent.setup();
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Users" }));
    await screen.findByRole("heading", { name: "Users" });

    await user.type(screen.getByLabelText("Username"), "newviewer");
    await user.type(screen.getByLabelText("Display name"), "<img src=x>");
    const password = screen.getByLabelText("Initial password");
    expect(password).toHaveAttribute("type", "password");
    await user.type(password, "runtime-created-passphrase");
    await user.click(screen.getByRole("button", { name: "Create user" }));
    expect(apiMocks.createUser).toHaveBeenCalledWith(
      expect.objectContaining({
        username: "newviewer",
        display_name: "<img src=x>",
        password: "runtime-created-passphrase"
      })
    );
    expect(password).toHaveValue("");

    await user.selectOptions(
      screen.getByRole("combobox", { name: "Role for admin" }),
      "analyst"
    );
    expect(confirm).toHaveBeenCalled();
    expect(apiMocks.updateUser).toHaveBeenCalledWith(1, { role: "analyst" });
    confirm.mockRestore();
  });

  it("renders audit metadata as inert text and supports filtering", async () => {
    const user = userEvent.setup();
    apiMocks.getAuditEvents.mockResolvedValue([
      {
        ...auditFixture,
        metadata: { display_name: "<script>window.pwned=true</script>" }
      }
    ]);
    await renderAuthenticatedApp();
    await user.click(screen.getByRole("button", { name: "Audit Log" }));

    expect(
      await screen.findByText(
        '{"display_name":"<script>window.pwned=true</script>"}'
      )
    ).toBeInTheDocument();
    expect(document.querySelectorAll("script")).toHaveLength(0);
    await user.type(screen.getByLabelText("Actor"), "admin");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    expect(apiMocks.getAuditEvents).toHaveBeenLastCalledWith(
      expect.objectContaining({ actor: "admin" })
    );
  });

  it("does not write authentication material to browser storage", async () => {
    const localSet = vi.spyOn(Storage.prototype, "setItem");
    const sessionSet = vi.spyOn(window.sessionStorage, "setItem");
    await renderAuthenticatedApp();

    expect(localSet).not.toHaveBeenCalled();
    expect(sessionSet).not.toHaveBeenCalled();
    localSet.mockRestore();
    sessionSet.mockRestore();
  });
});
