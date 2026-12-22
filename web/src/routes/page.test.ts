import { render } from "svelte/server";
import { afterEach, describe, expect, it } from "vitest";

import { appConfig } from "#lib/stores/config.js";
import Page from "./+page.svelte";

describe("home page", () => {
    afterEach(() => appConfig.set({}));

    it("does not mention the EML upload when it is disabled", () => {
        appConfig.set({});

        const { body } = render(Page);
        expect(body).toContain("Send a test email from your mail server");
        expect(body).not.toMatch(/\.eml|EML|upload|type="file"/i);
    });

    it("offers the EML upload when it is enabled", () => {
        appConfig.set({ eml_upload_enabled: true, max_message_size: 50 * 1024 * 1024 });

        const { body } = render(Page);
        expect(body).toContain("EML Upload");
        expect(body).toContain("or upload an .eml file");
        expect(body).toContain('type="file"');
        expect(body).toContain("50 MB max");
    });
});
