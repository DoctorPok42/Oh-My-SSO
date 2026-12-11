"use server";

import { act, api, apiPath } from "@/lib/api";
import type { Webhook, WebhookDelivery, WebhookFormat } from "@/lib/types";

export type WebhookBody = {
  url?: string;
  format?: WebhookFormat;
  /** Empty: every action. */
  events?: string[];
  enabled?: boolean;
};

export async function createWebhook(realm: string, body: WebhookBody) {
  return act(() => api<Webhook>(apiPath(["realms", realm, "webhooks"]), { method: "POST", body }));
}

export async function updateWebhook(realm: string, id: string, body: WebhookBody) {
  return act(() => api<Webhook>(apiPath(["realms", realm, "webhooks", id]), { method: "PATCH", body }));
}

export async function deleteWebhook(realm: string, id: string) {
  return act(() => api<void>(apiPath(["realms", realm, "webhooks", id]), { method: "DELETE" }));
}

export async function rotateWebhookSecret(realm: string, id: string) {
  return act(() => api<Webhook>(apiPath(["realms", realm, "webhooks", id, "secret"]), { method: "POST" }));
}

export async function resendWebhookDelivery(realm: string, id: string, deliveryId: string) {
  return act(() =>
    api<WebhookDelivery>(apiPath(["realms", realm, "webhooks", id, "deliveries", deliveryId, "resend"]), {
      method: "POST",
    }),
  );
}
