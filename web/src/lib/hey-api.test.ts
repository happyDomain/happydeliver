import { afterEach, describe, expect, it, vi } from "vitest";

import { getTest } from "./api/sdk.gen";

describe("API client errors", () => {
    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it("hands over the API's error on a 400, not a body already read", async () => {
        const apiError = {
            error: "invalid_id",
            message: "Invalid test ID format",
            details: "illegal base32 data at input byte 0",
        };
        vi.stubGlobal(
            "fetch",
            vi.fn(
                async () =>
                    new Response(JSON.stringify(apiError), {
                        status: 400,
                        headers: { "Content-Type": "application/json; charset=utf-8" },
                    }),
            ),
        );

        const response = await getTest({
            baseUrl: "http://localhost/api",
            path: { id: "zzz" },
        });

        expect(response.response?.status).toBe(400);
        expect(response.error).toEqual(apiError);
    });
});
