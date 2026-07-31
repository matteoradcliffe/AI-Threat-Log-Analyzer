import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  addAlertNote,
  ApiRequestError,
  clearAuthMemory,
  exportAlerts,
  login,
  runDetections,
  setUnauthorizedHandler,
  updateAlertsWorkflow,
  updateAlertWorkflow
} from "../services/api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

describe("centralized authenticated API service", () => {
  beforeEach(() => {
    clearAuthMemory();
    setUnauthorizedHandler(null);
    vi.restoreAllMocks();
  });

  it("keeps CSRF in memory and attaches credentials to mutations", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: { csrf_token: "runtime-csrf", authenticated: false }
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: {
            user: {
              id: 1,
              username: "admin",
              display_name: "Admin",
              role: "admin",
              is_active: true,
              last_login_at: null,
              created_at: "2026-07-29T00:00:00Z",
              updated_at: "2026-07-29T00:00:00Z",
              permissions: []
            },
            csrf_token: "authenticated-csrf"
          }
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: { detected_count: 0, inserted_count: 0, detected_by_type: {} }
        })
      );
    vi.stubGlobal("fetch", fetchMock);
    const storageSpy = vi.spyOn(Storage.prototype, "setItem");

    await login("admin", "runtime-only-value");
    await runDetections();

    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/auth/csrf");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/auth/login");
    expect(fetchMock.mock.calls[2][0]).toBe("/api/detections/run");
    for (const [, options] of fetchMock.mock.calls) {
      expect(options.credentials).toBe("include");
    }
    const loginHeaders = new Headers(fetchMock.mock.calls[1][1].headers);
    expect(loginHeaders.get("X-CSRF-Token")).toBe("runtime-csrf");
    const mutationHeaders = new Headers(fetchMock.mock.calls[2][1].headers);
    expect(mutationHeaders.get("X-CSRF-Token")).toBe("authenticated-csrf");
    expect(storageSpy).not.toHaveBeenCalled();
  });

  it("handles 401 globally but preserves a distinct 403 error", async () => {
    const unauthorized = vi.fn();
    setUnauthorizedHandler(unauthorized);
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          jsonResponse({
            success: true,
            data: { csrf_token: "csrf-one", authenticated: false }
          })
        )
        .mockResolvedValueOnce(
          jsonResponse({ success: false, error: "Authentication required" }, 401)
        )
    );
    await expect(runDetections()).rejects.toMatchObject({ status: 401 });
    expect(unauthorized).toHaveBeenCalledOnce();

    clearAuthMemory();
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          jsonResponse({
            success: true,
            data: { csrf_token: "csrf-two", authenticated: true }
          })
        )
        .mockResolvedValueOnce(
          jsonResponse({ success: false, error: "Permission denied" }, 403)
        )
    );
    let forbidden: unknown;
    try {
      await runDetections();
    } catch (error) {
      forbidden = error;
    }
    expect(forbidden).toBeInstanceOf(ApiRequestError);
    expect(forbidden).toMatchObject({ status: 403, message: "Permission denied" });
    expect(unauthorized).toHaveBeenCalledOnce();
  });

  it("sends authenticated workflow, note, bulk, and export requests", async () => {
    const user = {
      id: 1,
      username: "admin",
      display_name: "Admin",
      role: "admin",
      is_active: true,
      last_login_at: null,
      created_at: "2026-07-29T00:00:00Z",
      updated_at: "2026-07-29T00:00:00Z",
      permissions: ["triage_alerts", "view_alerts"]
    };
    const alert = {
      id: 7,
      status: "investigating",
      disposition: "inconclusive",
      assigned_to: "analyst"
    };
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: { csrf_token: "login-csrf", authenticated: false }
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: { user, csrf_token: "workflow-csrf" }
        })
      )
      .mockResolvedValueOnce(jsonResponse({ success: true, data: alert }))
      .mockResolvedValueOnce(
        jsonResponse({
          success: true,
          data: {
            id: 3,
            alert_id: 7,
            author_user_id: 1,
            author_username: "admin",
            body: "Investigated",
            created_at: "2026-07-30T12:00:00Z"
          }
        }, 201)
      )
      .mockResolvedValueOnce(jsonResponse({ success: true, data: [alert] }))
      .mockResolvedValueOnce(
        new Response("id,status\r\n7,investigating\r\n", {
          status: 200,
          headers: { "Content-Type": "text/csv" }
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    await login("admin", "runtime-only-value");
    await updateAlertWorkflow(7, {
      status: "investigating",
      disposition: "inconclusive",
      assigned_to: "analyst"
    });
    await addAlertNote(7, "Investigated");
    await updateAlertsWorkflow([7], { status: "resolved" });
    const exported = await exportAlerts(
      {
        status: "investigating",
        severity: "",
        assigned_to: "",
        limit: 100
      },
      "csv"
    );

    expect(await exported.text()).toContain("7,investigating");
    expect(fetchMock.mock.calls[2][0]).toMatch("/api/alerts/7/workflow");
    expect(fetchMock.mock.calls[2][1]).toMatchObject({
      method: "PATCH",
      credentials: "include"
    });
    expect(JSON.parse(fetchMock.mock.calls[2][1].body)).toEqual({
      status: "investigating",
      disposition: "inconclusive",
      assigned_to: "analyst"
    });
    expect(fetchMock.mock.calls[3][0]).toMatch("/api/alerts/7/notes");
    expect(fetchMock.mock.calls[4][0]).toMatch("/api/alerts/bulk-workflow");
    expect(JSON.parse(fetchMock.mock.calls[4][1].body)).toEqual({
      alert_ids: [7],
      status: "resolved"
    });
    expect(fetchMock.mock.calls[5][0]).toMatch("/api/alerts/export");
    expect(JSON.parse(fetchMock.mock.calls[5][1].body)).toEqual({
      format: "csv",
      status: "investigating"
    });
    for (const callIndex of [2, 3, 4, 5]) {
      const headers = new Headers(fetchMock.mock.calls[callIndex][1].headers);
      expect(headers.get("X-CSRF-Token")).toBe("workflow-csrf");
    }
  });
});
