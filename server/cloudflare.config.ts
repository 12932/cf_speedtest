import { defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	// Set CLOUDFLARE_ACCOUNT_ID to deploy; kept out of the repo
	accountId: process.env.CLOUDFLARE_ACCOUNT_ID,
	worker: {
		name: "worker-speedtest-server",
		entrypoint,
		// UDP ingress needs 2026-12-16 or later
		compatibilityDate: "2026-12-18",
		domains: ["speedtest.obscenegaming.net"],
		// Local `cf dev` only. In production, UDP arrives through the Spectrum app
		// speedtest-udp.obscenegaming.net:443 (traffic_type "worker").
		triggers: [triggers.connect({ protocol: "udp", port: 9443 })],
	},
});
