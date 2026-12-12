"use client";

import { Plus, RefreshCw } from "lucide-react";
import { useState } from "react";
import { ConfirmAction } from "@/components/console/confirm";
import { Drawer, useDrawerUrl, useEditLock } from "@/components/console/drawer";
import { Pagination } from "@/components/console/pagination";
import { SecretOnceDialog } from "@/components/console/secret-once";
import { StatusBadge } from "@/components/console/status-badge";
import { useStepUp } from "@/components/console/step-up";
import { useAction } from "@/components/console/use-action";
import { WebhookFormatSelect } from "@/components/console/webhook-format-select";
import { Banner } from "@/components/ui/banner";
import { Button } from "@/components/ui/button";
import { CheckboxField } from "@/components/ui/checkbox";
import { ChipSelect } from "@/components/ui/chip-select";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useT } from "@/i18n/client";
import { formatDateTime } from "@/lib/format";
import type { List, Webhook, WebhookDelivery, WebhookFormat } from "@/lib/types";
import { sameContent } from "@/lib/utils";
import { WEBHOOK_FORMATS } from "@/lib/webhook-format";
import {
  createWebhook,
  deleteWebhook,
  resendWebhookDelivery,
  rotateWebhookSecret,
  updateWebhook,
  type WebhookBody,
} from "./actions";

/** A category of the audit catalogue and its actions, already translated. */
export type EventGroup = { label: string; options: { id: string; name: string; hint?: string }[] };

type Draft = { url: string; format: WebhookFormat; all: boolean; events: string[]; enabled: boolean };

function toDraft(w: Webhook | null): Draft {
  if (!w) return { url: "", format: "json", all: false, events: [], enabled: true };
  return { url: w.url, format: w.format, all: w.events.length === 0, events: w.events, enabled: w.enabled };
}

export function NewWebhookButton() {
  const { openNew } = useDrawerUrl();
  const stepUp = useStepUp();
  const { t } = useT();
  return (
    <Button onClick={() => stepUp.ensure(openNew, "new=1")}>
      <Plus />
      {t("webhooks.new", "New webhook")}
    </Button>
  );
}

export function WebhookRowActions({
  realm,
  webhook,
  writable,
}: Readonly<{
  realm: string;
  webhook: Webhook;
  writable: boolean;
}>) {
  const { openEdit } = useDrawerUrl();
  const { t } = useT();
  // A long path is cut at the end: its start tells it apart.
  const url = webhook.url.length > 60 ? `${webhook.url.slice(0, 60)}…` : webhook.url;
  return (
    <div className="flex justify-end gap-2">
      <Button variant="secondary" size="xs" onClick={() => openEdit(webhook.id)}>
        {writable ? t("common.edit", "Edit") : t("common.view", "View")}
      </Button>
      {writable && (
        <ConfirmAction
          trigger={t("common.delete", "Delete")}
          title={t("webhooks.delete.title", "Delete the webhook to {url}?", { url })}
          description={t(
            "webhooks.delete.text",
            "It stops receiving audit entries at once; what is still waiting is not sent, and its delivery log goes too.",
          )}
          confirmLabel={t("webhooks.delete.confirm", "Delete webhook")}
          success={t("webhooks.delete.done", "Webhook deleted")}
          action={() => deleteWebhook(realm, webhook.id)}
        />
      )}
    </div>
  );
}

export function WebhookDrawer({
  realm,
  mode,
  webhook,
  groups,
  deliveries,
  offset,
  writable,
}: Readonly<{
  realm: string;
  mode: "create" | "edit" | null;
  webhook: Webhook | null;
  groups: EventGroup[];
  /** A page of its delivery log (edit). */
  deliveries: List<WebhookDelivery> | null;
  offset: number;
  writable: boolean;
}>) {
  const { closeDropping, openEdit } = useDrawerUrl();
  // The page of the log (offset) belongs to this webhook: the next one opens
  // on its first page.
  const close = () => closeDropping(["offset"]);
  const { run, pending } = useAction();
  const { t } = useT();
  const [draft, setDraft] = useState<Draft>(() => toDraft(webhook));
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<{ field?: string; message: string } | null>(null);
  const key = mode === "create" ? "new" : (webhook?.id ?? "");
  const [lastKey, setLastKey] = useState(key);
  if (key !== lastKey) {
    setLastKey(key);
    setDraft(toDraft(webhook));
    setError(null);
  }
  let intent: string | undefined;
  if (mode === "create") intent = "new=1";
  else if (webhook) intent = `edit=${webhook.id}`;
  const { locked, banner } = useEditLock({ canWrite: writable, intent });
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => ({ ...d, [k]: v }));
  // Actions ticked before "every action" stay in the draft (unticking brings them back) but are not sent.
  const dirty = !sameContent({ ...draft, events: draft.all ? [] : draft.events }, toDraft(webhook));
  const err = (field: string) => (error?.field === field ? error.message : undefined);
  const format = WEBHOOK_FORMATS[draft.format];
  const labels = new Map(groups.flatMap((g) => g.options.map((o) => [o.id, o.name] as const)));

  let submitLabel = t("common.save", "Save");
  if (pending) submitLabel = t("common.saving", "Saving…");
  else if (mode === "create") submitLabel = t("webhooks.create", "Create webhook");

  async function save() {
    setError(null);
    // An empty list means every action: never send one by mistake.
    if (!draft.all && draft.events.length === 0) {
      setError({
        field: "events",
        message: t("webhooks.events_required", "Pick at least one action, or every action."),
      });
      return;
    }
    const body: WebhookBody = {
      url: draft.url.trim(),
      format: draft.format,
      events: draft.all ? [] : draft.events,
      enabled: draft.enabled,
    };
    if (mode === "create") {
      const r = await run(() => createWebhook(realm, body), {
        quiet: true,
        intent,
        success: t("webhooks.created", "Webhook created"),
      });
      if (!r.ok) return setError({ field: r.field, message: r.message });
      setSecret(format.signed ? (r.data.secret ?? null) : null);
      openEdit(r.data.id);
      return;
    }
    const r = await run(() => updateWebhook(realm, webhook!.id, body), {
      quiet: true,
      success: t("webhooks.saved", "Webhook saved"),
    });
    if (!r.ok) setError({ field: r.field, message: r.message });
  }

  return (
    <>
      <Drawer
        open={mode !== null}
        onClose={close}
        dirty={dirty}
        title={mode === "create" ? t("webhooks.new", "New webhook") : (webhook?.url ?? "")}
        description={t(
          "webhooks.description",
          "Each audit entry it listens to is POSTed to the endpoint. A failed post is tried again for 24 hours.",
        )}
        footer={
          <>
            <Button onClick={save} loading={pending} disabled={locked || pending}>
              {submitLabel}
            </Button>
            <Button variant="secondary" onClick={close}>
              {t("common.cancel", "Cancel")}
            </Button>
          </>
        }
      >
        {banner}
        {error && !error.field && <Banner tone="danger">{error.message}</Banner>}
        <fieldset disabled={locked} className="space-y-5">
          <Field
            label={t("webhooks.field.format", "Format")}
            htmlFor="w-format"
            hint={
              format.signed
                ? t("webhooks.field.format_json_hint", "Signed as Standard Webhooks.")
                : t("webhooks.field.format_chat_hint", "A message in the channel. Pick few actions.")
            }
            error={err("format")}
          >
            <WebhookFormatSelect id="w-format" value={draft.format} onChange={(v) => set("format", v)} />
          </Field>
          <Field
            label={t("webhooks.field.url", "Endpoint URL")}
            htmlFor="w-url"
            hint={t("webhooks.field.url_hint", "https only. Its key is shown as \u2026")}
            error={err("url")}
          >
            <Input
              id="w-url"
              autoFocus={mode === "create"}
              className="font-mono"
              value={draft.url}
              onChange={(e) => set("url", e.target.value)}
              placeholder={t("common.example", "e.g. {value}", { value: format.example })}
            />
          </Field>
          <CheckboxField
            id="w-enabled"
            label={t("webhooks.field.enabled", "Enabled")}
            hint={t("webhooks.field.enabled_hint", "Off: no entry is queued, and what waits is given up.")}
            checked={draft.enabled}
            onCheckedChange={(v) => set("enabled", v === true)}
          />
          <Field label={t("webhooks.field.events", "Actions sent")} error={err("events")}>
            <div className="space-y-4">
              <CheckboxField
                id="w-all"
                label={t("webhooks.all_events", "All actions")}
                hint={t("webhooks.all_events_hint", "Every audit entry of the realm, including sign-ins.")}
                checked={draft.all}
                onCheckedChange={(v) => set("all", v === true)}
              />
              {!draft.all &&
                groups.map((g) => (
                  <div key={g.label} className="space-y-2">
                    <p className="text-[12px] font-semibold text-text-secondary">{g.label}</p>
                    <ChipSelect
                      label={g.label}
                      options={g.options}
                      value={draft.events.filter((e) => g.options.some((o) => o.id === e))}
                      onChange={(v) =>
                        set("events", [...draft.events.filter((e) => !g.options.some((o) => o.id === e)), ...v])
                      }
                      disabled={locked}
                    />
                  </div>
                ))}
            </div>
          </Field>
        </fieldset>

        {mode === "edit" && webhook && (
          <>
            {format.signed && (
              <Field
                label={t("webhooks.field.secret", "Signing secret")}
                hint={t(
                  "webhooks.field.secret_hint",
                  "Shown once, when it is made. The endpoint checks webhook-signature with it.",
                )}
              >
                <div className="flex items-center gap-3">
                  <code className="flex-1 rounded-sm border border-border bg-surface-alt px-3 py-2 font-mono text-[13px] text-text-muted">
                    whsec_••••••••••••••••
                  </code>
                  <ConfirmAction
                    trigger={
                      <>
                        <RefreshCw className="size-3.5" />
                        {t("clients.secret.regenerate", "Regenerate")}
                      </>
                    }
                    size="sm"
                    variant="secondary"
                    disabled={locked}
                    title={t("webhooks.secret.regenerate_title", "Regenerate the signing secret?")}
                    description={t(
                      "webhooks.secret.regenerate_text",
                      "The next posts are signed with the new secret: the endpoint refuses them until it is configured with it.",
                    )}
                    confirmLabel={t("webhooks.secret.regenerate_confirm", "Regenerate secret")}
                    action={() => rotateWebhookSecret(realm, webhook.id)}
                    onDone={(d) => setSecret(d.secret ?? null)}
                  />
                </div>
              </Field>
            )}
            <DeliveryLog
              realm={realm}
              webhook={webhook}
              deliveries={deliveries}
              offset={offset}
              labels={labels}
              locked={locked}
            />
          </>
        )}
      </Drawer>

      <SecretOnceDialog
        open={!!secret}
        title={t("webhooks.secret.title", "Signing secret")}
        description={t(
          "webhooks.secret.configure",
          "Configure the endpoint with it to check the webhook-signature header.",
        )}
        items={secret ? [{ label: t("webhooks.field.secret", "Signing secret"), value: secret }] : []}
        onDone={() => setSecret(null)}
      />
    </>
  );
}

function DeliveryLog({
  realm,
  webhook,
  deliveries,
  offset,
  labels,
  locked,
}: Readonly<{
  realm: string;
  webhook: Webhook;
  deliveries: List<WebhookDelivery> | null;
  offset: number;
  labels: ReadonlyMap<string, string>;
  locked: boolean;
}>) {
  const { t, tn, locale } = useT();
  const items = deliveries?.items ?? [];
  return (
    <section className="space-y-3">
      <h3 className="text-[14px] font-semibold">{t("webhooks.deliveries", "Deliveries")}</h3>
      {items.length === 0 ? (
        <p className="text-[13px] text-text-muted">{t("webhooks.no_delivery", "Nothing sent yet.")}</p>
      ) : (
        <ul className="space-y-2">
          {items.map((d) => {
            let when = t("webhooks.queued_at", "Queued {when}", { when: formatDateTime(d.created_at, locale) });
            if (d.status === "delivered" && d.delivered_at) {
              when = t("webhooks.delivered_at", "Delivered {when}", { when: formatDateTime(d.delivered_at, locale) });
            } else if (d.status === "pending" && d.next_attempt_at) {
              when = t("webhooks.next_attempt", "Next attempt {when}", {
                when: formatDateTime(d.next_attempt_at, locale),
              });
            }
            const answer = d.response_status ? `HTTP ${d.response_status}` : "";
            return (
              <li key={d.id} className="flex items-start gap-3 rounded-lg border border-border p-3">
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2 text-[13px] font-medium">
                    {labels.get(d.action) ?? d.action}
                    <StatusBadge status={d.status} />
                    {d.attempts > 1 && (
                      <span className="text-[12px] font-normal text-text-muted">
                        {tn("webhooks.attempts", d.attempts, "{count} attempt", "{count} attempts")}
                      </span>
                    )}
                  </p>
                  <p className="text-[12px] text-text-muted">{[answer, when].filter(Boolean).join(" · ")}</p>
                  {d.last_error && d.status !== "delivered" && (
                    <p className="mt-1 text-[12px] break-words text-text-muted">{d.last_error}</p>
                  )}
                </div>
                {d.can_resend && (
                  <ConfirmAction
                    variant="secondary"
                    size="xs"
                    disabled={locked}
                    trigger={
                      d.status === "pending" ? t("webhooks.retry_now", "Retry now") : t("webhooks.resend", "Send again")
                    }
                    title={t("webhooks.resend_title", "Send this entry again?")}
                    description={t(
                      "webhooks.resend_text",
                      "It is posted at once; if the endpoint still fails, it is tried again for 24 hours.",
                    )}
                    confirmLabel={t("webhooks.resend", "Send again")}
                    confirmVariant="primary"
                    success={t("webhooks.requeued", "Delivery queued")}
                    action={() => resendWebhookDelivery(realm, webhook.id, d.id)}
                  />
                )}
              </li>
            );
          })}
        </ul>
      )}
      {deliveries && (
        <Pagination
          basePath={`/r/${encodeURIComponent(realm)}/webhooks`}
          params={{ edit: webhook.id }}
          offset={offset}
          limit={deliveries.limit}
          count={items.length}
          total={deliveries.total}
        />
      )}
    </section>
  );
}
