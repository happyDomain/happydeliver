import type { Test } from "#lib/api/types.gen.js";

// How long to leave before the first check again: the message has yet to be sent.
export const FIRST_CHECK_DELAY = 10;

const MAX_DELAY = 10;
const RECEIVED_DELAY = 3;

/**
 * Seconds to wait before checking a test again.
 *
 * The wait grows with the checks already made, but stays short enough to tell the message
 * is there before its analysis is over. Once received, the report is a few seconds away.
 */
export function nextCheckDelay(status: Test["status"] | undefined, checks: number): number {
    if (status === "received") return RECEIVED_DELAY;
    return Math.min(MAX_DELAY, Math.floor(3 + checks * 0.5));
}
