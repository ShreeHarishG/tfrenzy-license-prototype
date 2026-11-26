import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { getDefaultShieldDataDir } from "../device/device-identity.js";

export const DEFAULT_CLOCK_ROLLBACK_TOLERANCE_MS = 5_000;

export interface ClockStateOptions {
  productId?: string;
  dataDir?: string;
  clockStatePath?: string;
  toleranceMs?: number;
}

export interface ClockStateRecord {
  lastSeenAt: string;
}

export type ClockCheckResult =
  | { ok: true; lastSeenAt: string; advanced: boolean }
  | {
      ok: false;
      code: "CLOCK_ROLLBACK_DETECTED" | "CLOCK_STATE_INVALID";
      message: string;
      details?: Record<string, unknown>;
    };

/**
 * Resolves the file path used to persist the monotonic last-seen timestamp.
 */
export function getClockStatePath(options: ClockStateOptions = {}): string {
  if (options.clockStatePath) {
    return path.resolve(options.clockStatePath);
  }
  const baseDir = options.dataDir
    ? path.resolve(options.dataDir)
    : getDefaultShieldDataDir(options.productId);
  return path.join(baseDir, "clock-state.json");
}

/**
 * Reads the persisted monotonic clock state if present.
 */
export async function readClockState(
  options: ClockStateOptions = {},
): Promise<
  | { exists: false }
  | { exists: true; ok: true; record: ClockStateRecord }
  | { exists: true; ok: false; message: string }
> {
  const filePath = getClockStatePath(options);
  let raw: string;
  try {
    raw = await readFile(filePath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
      return { exists: false };
    }
    return {
      exists: true,
      ok: false,
      message: `Unable to read clock state file at ${filePath}.`,
    };
  }

  try {
    const parsed = JSON.parse(raw) as unknown;
    if (
      typeof parsed !== "object" ||
      parsed === null ||
      Array.isArray(parsed) ||
      typeof (parsed as { lastSeenAt?: unknown }).lastSeenAt !== "string"
    ) {
      return {
        exists: true,
        ok: false,
        message: "Clock state file is malformed.",
      };
    }

    const lastSeenAt = (parsed as { lastSeenAt: string }).lastSeenAt;
    if (!Number.isFinite(Date.parse(lastSeenAt))) {
      return {
        exists: true,
        ok: false,
        message: "Clock state file contains an invalid timestamp.",
      };
    }

    return { exists: true, ok: true, record: { lastSeenAt } };
  } catch {
    return {
      exists: true,
      ok: false,
      message: "Clock state file does not contain valid JSON.",
    };
  }
}

/**
 * Checks whether the current system clock appears to have been rolled back
 * relative to the persisted lastSeenAt timestamp, and advances lastSeenAt when forward.
 */
export async function checkAndAdvanceClockState(
  now: Date,
  options: ClockStateOptions = {},
): Promise<ClockCheckResult> {
  const filePath = getClockStatePath(options);
  const toleranceMs = options.toleranceMs ?? DEFAULT_CLOCK_ROLLBACK_TOLERANCE_MS;
  const nowMs = now.getTime();
  const nowIso = now.toISOString();

  const existing = await readClockState(options);
  if (existing.exists && !existing.ok) {
    return {
      ok: false,
      code: "CLOCK_STATE_INVALID",
      message: existing.message,
      details: { clockStatePath: filePath },
    };
  }

  if (existing.exists && existing.ok) {
    const lastSeenMs = Date.parse(existing.record.lastSeenAt);
    if (nowMs + toleranceMs < lastSeenMs) {
      return {
        ok: false,
        code: "CLOCK_ROLLBACK_DETECTED",
        message: `System clock (${nowIso}) is earlier than last seen timestamp (${existing.record.lastSeenAt}).`,
        details: {
          currentTime: nowIso,
          lastSeenAt: existing.record.lastSeenAt,
          toleranceMs,
        },
      };
    }

    if (nowMs <= lastSeenMs) {
      return { ok: true, lastSeenAt: existing.record.lastSeenAt, advanced: false };
    }
  }

  await mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
  await writeFile(
    filePath,
    `${JSON.stringify({ lastSeenAt: nowIso }, null, 2)}\n`,
    { encoding: "utf8", mode: 0o600 },
  );

  return { ok: true, lastSeenAt: nowIso, advanced: true };
}
