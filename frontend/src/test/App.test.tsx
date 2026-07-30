import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "../App";
import {
  alertFixture,
  enrichmentFixture,
  eventFixture,
  importFixture,
  statsFixture,
  summaryFixture,
} from "./fixtures";

const apiMocks = vi.hoisted(() => ({
  getHealth: vi.fn(),
  getStats: vi.fn(),
  getEvents: vi.fn(),
  getEvent: vi.fn(),
  getAlerts: vi.fn(),
  getAlert: vi.fn(),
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

beforeEach(() => {
  vi.clearAllMocks();
  window.history.replaceState({}, "", "/");
  apiMocks.getHealth.mockResolvedValue({ status: "ok" });
  apiMocks.getStats.mockResolvedValue(statsFixture);
  apiMocks.getAlerts.mockResolvedValue([alertFixture]);
  apiMocks.getAlert.mockResolvedValue(alertFixture);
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
    render(<App />);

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
    render(<App />);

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

    render(<App />);

    expect(await screen.findByText("API unavailable")).toBeInTheDocument();
    expect(
      screen.getByText("API unavailable. Start the Flask service and try again."),
    ).toBeInTheDocument();
  });

  it("shows loading and empty states", async () => {
    apiMocks.getStats.mockReturnValue(new Promise(() => undefined));
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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

  it("opens from the keyboard, traps focus, and restores the alert row", async () => {
    const user = userEvent.setup();
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
    render(<App />);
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
