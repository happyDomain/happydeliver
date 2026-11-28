import { describe, expect, it } from "vitest";

import { sophosEmailClassDecides, sophosEmailSpamClass, sophosRules } from "./sophos.js";

describe("sophosEmailClassDecides", () => {
    it("lets the known classes settle the verdict", () => {
        for (const cls of ["Confirmed", "Suspected L2", "NonSpam", "Bulk"]) {
            expect(sophosEmailClassDecides(cls)).toBe(true);
        }
    });

    it("leaves the probability to decide otherwise", () => {
        expect(sophosEmailClassDecides("DisallowedCountry")).toBe(false);
        expect(sophosEmailClassDecides()).toBe(false);
    });
});

describe("sophosEmailSpamClass", () => {
    it("takes Confirmed and Suspected as spam", () => {
        expect(sophosEmailSpamClass("Confirmed")).toBe(true);
        expect(sophosEmailSpamClass("Suspected L3")).toBe(true);
    });

    it("leaves the other classes alone", () => {
        expect(sophosEmailSpamClass("NonSpam")).toBe(false);
        expect(sophosEmailSpamClass("Bulk")).toBe(false);
        expect(sophosEmailSpamClass()).toBe(false);
    });
});

describe("sophosRules", () => {
    it("splits the rules weighing on the verdict from the others", () => {
        const rules = sophosRules([
            { name: "BODY_SIZE_2000_LESS", weight: 0 },
            { name: "FROM_NAME_ONE_WORD", weight: 0.05 },
            { name: "__HAS_FROM", weight: 0 },
            { name: "HTML_70_90", weight: 0.1 },
            { name: "__CT", weight: 0 },
            { name: "NEGATIVE", weight: -0.5 },
        ]);

        expect(rules.weighted).toEqual([
            ["FROM_NAME_ONE_WORD", { name: "FROM_NAME_ONE_WORD", score: 0.05 }],
            ["HTML_70_90", { name: "HTML_70_90", score: 0.1 }],
            ["NEGATIVE", { name: "NEGATIVE", score: -0.5 }],
        ]);
        expect(rules.unweighted).toEqual(["BODY_SIZE_2000_LESS"]);
        expect(rules.internal).toBe(2);
    });

    it("keeps an internal sub-rule that weighs", () => {
        expect(sophosRules([{ name: "__ODD", weight: 1 }]).weighted).toHaveLength(1);
    });

    it("takes no rules", () => {
        expect(sophosRules()).toEqual({ weighted: [], unweighted: [], internal: 0 });
    });
});
