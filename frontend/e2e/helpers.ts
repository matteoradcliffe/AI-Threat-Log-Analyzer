import { expect, type Page } from "@playwright/test";

export const adminUsername = process.env.E2E_ADMIN_USERNAME ?? "";
export const adminPassword = process.env.E2E_ADMIN_PASSWORD ?? "";
export const hasAdminCredentials = Boolean(adminUsername && adminPassword);

export async function login(
  page: Page,
  username = adminUsername,
  password = adminPassword,
  returnPath = "/"
): Promise<void> {
  await page.goto(returnPath);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("API connected")).toBeVisible();
}

export async function logout(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
}

export async function csrfToken(page: Page): Promise<string> {
  const response = await page.request.get("/api/auth/csrf");
  expect(response.ok()).toBe(true);
  return (await response.json()).data.csrf_token;
}

export async function apiMutation(
  page: Page,
  path: string,
  options: {
    method?: "post" | "patch" | "delete";
    data?: object;
    multipart?: Record<string, unknown>;
  } = {}
) {
  const token = await csrfToken(page);
  const method = options.method ?? "post";
  return page.request[method](path, {
    headers: { "X-CSRF-Token": token },
    ...(options.data ? { data: options.data } : {}),
    ...(options.multipart ? { multipart: options.multipart } : {})
  });
}
