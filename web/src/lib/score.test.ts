import { describe, expect, it } from "vitest";

import { lowestGrade } from "#lib/score.js";

describe("lowestGrade", () => {
    it("picks the worst grade", () => {
        expect(lowestGrade(["A+", "C", "B"])).toBe("C");
        expect(lowestGrade(["A", "A+"])).toBe("A");
    });

    it("skips the sections left without a grade", () => {
        expect(lowestGrade([undefined, "B", ""])).toBe("B");
        expect(lowestGrade([undefined])).toBeUndefined();
    });
});
