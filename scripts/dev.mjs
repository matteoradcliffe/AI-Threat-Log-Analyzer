import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";

const projectRoot = process.cwd();
const frontendPort = process.env.FRONTEND_PORT || "5173";
const backendPort = process.env.FLASK_PORT || "5000";
const backendUrl = `http://127.0.0.1:${backendPort}`;
const frontendOrigin = `http://localhost:${frontendPort}`;
const npmArguments = [
  "--prefix",
  "frontend",
  "run",
  "dev",
  "--",
  "--port",
  frontendPort,
  "--strictPort"
];
const npmCommand = process.env.npm_execpath ? process.execPath : "npm";
const resolvedNpmArguments = process.env.npm_execpath
  ? [process.env.npm_execpath, ...npmArguments]
  : npmArguments;

let backendProcess;
let frontendProcess;
let shuttingDown = false;

function pythonCommand() {
  const virtualEnvironment = process.env.VIRTUAL_ENV;
  const candidates = process.platform === "win32"
    ? [
        virtualEnvironment && join(virtualEnvironment, "Scripts", "python.exe"),
        join(projectRoot, ".venv", "Scripts", "python.exe"),
        join(projectRoot, "venv", "Scripts", "python.exe")
      ]
    : [
        virtualEnvironment && join(virtualEnvironment, "bin", "python"),
        join(projectRoot, ".venv", "bin", "python"),
        join(projectRoot, "venv", "bin", "python")
      ];

  candidates.push("python");
  for (const candidate of [...new Set(candidates.filter(Boolean))]) {
    if (candidate !== "python" && !existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ["-c", "import flask, flask_cors"], {
      stdio: "ignore",
      windowsHide: true
    });
    if (probe.status === 0) return candidate;
  }
  throw new Error(
    "No Python interpreter with Flask was found. Activate the project virtual " +
      "environment and run: python -m pip install -r requirements.txt"
  );
}

async function apiIsHealthy() {
  try {
    const response = await fetch(`${backendUrl}/api/health`, {
      signal: AbortSignal.timeout(750)
    });
    if (!response.ok) return false;
    const payload = await response.json();
    return payload?.success === true && payload?.data?.status === "ok";
  } catch {
    return false;
  }
}

async function waitForApi() {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    if (backendProcess?.exitCode !== null) {
      throw new Error("The Flask API exited before becoming ready.");
    }
    if (await apiIsHealthy()) return;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`The Flask API did not become ready at ${backendUrl}.`);
}

function stopProcessTree(child) {
  if (!child?.pid || child.exitCode !== null) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], {
      stdio: "ignore",
      windowsHide: true
    });
  } else {
    child.kill("SIGTERM");
  }
}

function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  stopProcessTree(frontendProcess);
  stopProcessTree(backendProcess);
  process.exit(exitCode);
}

function watchChild(child, label) {
  child.on("error", (error) => {
    console.error(`[dev] Could not start ${label}: ${error.message}`);
    shutdown(1);
  });
  child.on("exit", (code, signal) => {
    if (shuttingDown) return;
    const reason = signal ? `signal ${signal}` : `code ${code ?? 1}`;
    console.error(`[dev] ${label} exited with ${reason}.`);
    shutdown(code || 1);
  });
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

async function start() {
  if (await apiIsHealthy()) {
    console.log(`[dev] Reusing the healthy API already running at ${backendUrl}.`);
  } else {
    const python = pythonCommand();
    console.log(`[dev] Starting Flask with ${python}.`);
    backendProcess = spawn(python, ["src/api.py"], {
      cwd: projectRoot,
      env: {
        ...process.env,
        FLASK_PORT: backendPort,
        FRONTEND_ORIGIN: process.env.FRONTEND_ORIGIN || frontendOrigin
      },
      stdio: "inherit"
    });
    watchChild(backendProcess, "Flask API");
    await waitForApi();
    console.log(`[dev] Flask API ready at ${backendUrl}.`);
  }

  frontendProcess = spawn(
    npmCommand,
    resolvedNpmArguments,
    {
      cwd: projectRoot,
      env: {
        ...process.env,
        VITE_API_BASE_URL: "/",
        VITE_DEV_API_TARGET: backendUrl
      },
      stdio: "inherit",
      windowsHide: true
    }
  );
  watchChild(frontendProcess, "Vite frontend");
  console.log(`[dev] Opening point: ${frontendOrigin}`);
  console.log("[dev] Press Ctrl+C once to stop both services.");
}

start().catch((error) => {
  console.error(`[dev] ${error.message}`);
  shutdown(1);
});
