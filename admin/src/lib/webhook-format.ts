import { m, type Msg } from "@/i18n";
import type { WebhookFormat } from "@/lib/types";

/**
 * The formats a webhook can be posted in, in the order of the select (the
 * server's list: package webhookformat). To add one: a line here and its name
 * in WebhookFormat.
 */
export const WEBHOOK_FORMATS: Record<WebhookFormat, { label: Msg; example: string; signed: boolean }> = {
  json: { label: m("webhooks.format.json", "JSON"), example: "https://siem.example.com/hooks/sso", signed: true },
  discord: {
    label: m("webhooks.format.discord", "Discord"),
    example: "https://discord.com/api/webhooks/<id>/<token>",
    signed: false,
  },
  slack: {
    label: m("webhooks.format.slack", "Slack"),
    example: "https://hooks.slack.com/services/T…/B…/…",
    signed: false,
  },
  teams: {
    label: m("webhooks.format.teams", "Microsoft Teams"),
    example: "https://….logic.azure.com/workflows/…",
    signed: false,
  },
};
