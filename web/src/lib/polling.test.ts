import { describe, expect, it } from "vitest";

import { nextCheckDelay } from "./polling";

describe("nextCheckDelay", () => {
    it("grows with the checks, up to a limit", () => {
        expect(nextCheckDelay("pending", 1)).toBe(3);
        expect(nextCheckDelay("pending", 6)).toBe(6);
        expect(nextCheckDelay("pending", 1000)).toBe(10);
    });

    it("stays short once the message is received", () => {
        expect(nextCheckDelay("received", 1000)).toBe(3);
    });

    it("keeps checking after a failure", () => {
        expect(nextCheckDelay("failed", 1000)).toBe(10);
        expect(nextCheckDelay("deferred", 1000)).toBe(10);
    });
});
