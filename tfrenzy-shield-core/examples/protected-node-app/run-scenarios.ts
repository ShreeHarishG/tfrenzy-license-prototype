import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

interface Scenario {
  name: string;
  args: string[];
  expectExitCode: number;
}

const APP_ENTRY = path.resolve("dist/examples/protected-node-app/index.js");
const PUBLIC_KEY = ".shield-demo/client-app/public.pem";
const DATA_DIR = ".shield-demo/client-data";

const SCENARIOS: Scenario[] = [
  {
    name: "1. Valid license startup + enabled analytics feature",
    args: [
      "--license",
      ".shield-demo/licenses/valid-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
      "--feature",
      "analytics",
    ],
    expectExitCode: 0,
  },
  {
    name: "2. Reject modified/tampered license",
    args: [
      "--license",
      ".shield-demo/licenses/tampered-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
    ],
    expectExitCode: 1,
  },
  {
    name: "3. Reject expired license",
    args: [
      "--license",
      ".shield-demo/licenses/expired-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
    ],
    expectExitCode: 1,
  },
  {
    name: "4. Reject license for another product",
    args: [
      "--license",
      ".shield-demo/licenses/wrong-product-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
    ],
    expectExitCode: 1,
  },
  {
    name: "5. Reject license bound to another installation",
    args: [
      "--license",
      ".shield-demo/licenses/wrong-machine-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
    ],
    expectExitCode: 1,
  },
  {
    name: "6. Block protected feature not included in license",
    args: [
      "--license",
      ".shield-demo/licenses/basic-features-license.json",
      "--public-key",
      PUBLIC_KEY,
      "--data-dir",
      DATA_DIR,
      "--feature",
      "analytics",
    ],
    expectExitCode: 2,
  },
];

async function runScenario(scenario: Scenario): Promise<boolean> {
  console.log(`\n=== ${scenario.name} ===`);
  let exitCode = 0;
  let stdout = "";
  let stderr = "";

  try {
    const out = await execFileAsync(process.execPath, [APP_ENTRY, ...scenario.args]);
    stdout = out.stdout;
    stderr = out.stderr;
  } catch (err) {
    const execErr = err as { code?: number; stdout?: string; stderr?: string };
    exitCode = execErr.code ?? 1;
    stdout = execErr.stdout ?? "";
    stderr = execErr.stderr ?? "";
  }

  if (stdout.trim()) {
    console.log(stdout.trimEnd());
  }
  if (stderr.trim()) {
    console.error(stderr.trimEnd());
  }

  const passed = exitCode === scenario.expectExitCode;
  console.log(
    `Result: exit=${exitCode} (expected ${scenario.expectExitCode}) -> ${passed ? "PASS" : "FAIL"}`,
  );
  return passed;
}

async function main(): Promise<void> {
  let allPassed = true;
  for (const scenario of SCENARIOS) {
    const ok = await runScenario(scenario);
    if (!ok) {
      allPassed = false;
    }
  }

  if (!allPassed) {
    process.exitCode = 1;
  }
}

await main();

