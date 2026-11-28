import { describe, expect, it } from "vitest";

import { upstreamSpamVerdictCards } from "./index.js";
import SophosEmailCard from "./SophosEmailCard.svelte";

describe("upstreamSpamVerdictCards", () => {
    it("shows Sophos Email's verdict with its own card", () => {
        expect(upstreamSpamVerdictCards.sophosemail).toBe(SophosEmailCard);
    });
});
