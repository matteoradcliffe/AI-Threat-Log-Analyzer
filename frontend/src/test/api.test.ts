import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApiRequestError,
  clearAuthMemory,
  login,
  runDetections,
  setUnauthorizedHandler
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
});
