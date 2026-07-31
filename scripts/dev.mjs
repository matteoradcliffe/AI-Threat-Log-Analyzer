import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import process from "node:process";

const projectRoot = resolve(import.meta.dirname, "..");
const frontendDirectory = resolve(projectRoot, "frontend");
const isWindows = process.platform === "win32";
const pythonExecutable = resolve(
  projectRoot,
  ".venv",
  isWindows ? "Scripts/python.exe" : "bin/python"
);
const viteExecutable = resolve(
  frontendDirectory,
  "node_modules/vite/bin/vite.js"
);

if (!existsSync(pythonExecutable)) {
  console.error(
    "Python environment not found. Complete the one-time setup in README.md first."
  );
  process.exit(1);
}

if (!existsSync(viteExecutable)) {
  console.error(
    "Frontend packages not found. Run `npm --prefix frontend install` once."
  );
  process.exit(1);
}

const backendHost = process.env.FLASK_HOST?.trim() || "127.0.0.1";
const backendPort = process.env.FLASK_PORT?.trim() || "5000";
const frontendHost = process.env.DEV_FRONTEND_HOST?.trim() || "127.0.0.1";
const frontendPort = process.env.DEV_FRONTEND_PORT?.trim() || "5173";

console.log("Starting the Threat Log Analyzer development services...");
console.log(`Open http://${frontendHost}:${frontendPort} when Vite is ready.`);
console.log("Press Ctrl+C once to stop both services.\n");

const backend = spawn(pythonExecutable, ["src/api.py"], {
  cwd: projectRoot,
  env: {
    ...process.env,
    FLASK_HOST: backendHost,
    FLASK_PORT: backendPort,
    FRONTEND_ORIGIN: ""
  },
  stdio: "inherit"
});

const frontend = spawn(
  process.execPath,
  [
    viteExecutable,
    "--host",
    frontendHost,
    "--port",
    frontendPort,
    "--strictPort"
  ],
  {
    cwd: frontendDirectory,
    env: {
      ...process.env,
      DEV_API_TARGET: `http://${backendHost}:${backendPort}`
    },
    stdio: "inherit"
  }
);

const services = [
  ["Flask API", backend],
  ["Vite frontend", frontend]
];
let stopping = false;

function stopServices() {
  if (stopping) return;
  stopping = true;
  for (const [, service] of services) {
    if (!service.killed) service.kill();
  }
}

for (const [name, service] of services) {
  service.on("error", (error) => {
    console.error(`${name} could not start: ${error.message}`);
    process.exitCode = 1;
    stopServices();
  });
  service.on("exit", (code, signal) => {
    if (stopping) return;
    const reason = signal ? `signal ${signal}` : `exit code ${code ?? 1}`;
    console.error(`${name} stopped unexpectedly (${reason}).`);
    process.exitCode = code || 1;
    stopServices();
  });
}

process.once("SIGINT", () => {
  console.log("\nStopping Flask and Vite...");
  stopServices();
});
process.once("SIGTERM", stopServices);
