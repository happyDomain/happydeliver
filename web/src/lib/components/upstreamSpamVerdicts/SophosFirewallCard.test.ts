import { describe, expect, it } from "vitest";

import { upstreamSpamVerdictCards } from "./index.js";
import SophosFirewallCard from "./SophosFirewallCard.svelte";

describe("upstreamSpamVerdictCards", () => {
    it("shows Sophos Firewall's verdict with its own card", () => {
        expect(upstreamSpamVerdictCards.sophosfirewall).toBe(SophosFirewallCard);
    });
});
