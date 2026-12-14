"use client";

import { ChevronDown, Plus, RefreshCw, X } from "lucide-react";
import { useState } from "react";
import { ConfirmAction } from "@/components/console/confirm";
import { Drawer, useDrawerUrl, useEditLock } from "@/components/console/drawer";
import { SuspendLink } from "@/components/console/suspend-link";
import { SecretOnceDialog } from "@/components/console/secret-once";
import { useStepUp } from "@/components/console/step-up";
import { StatusBadge } from "@/components/console/status-badge";
import { useAction } from "@/components/console/use-action";
import { Badge } from "@/components/ui/badge";
import { Banner } from "@/components/ui/banner";
import { Button } from "@/components/ui/button";
import { CheckboxField } from "@/components/ui/checkbox";
import { ChipSelect } from "@/components/ui/chip-select";
import { CopyField } from "@/components/ui/copy-button";
import { Field } from "@/components/ui/field";
import { Input, Textarea } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Segmented } from "@/components/ui/segmented";
import { TogglePill } from "@/components/ui/toggle-pill";
import { UriList } from "@/components/ui/uri-list";
import { useT } from "@/i18n/client";
import {
  acsRow,
  clientBody,
  draftFromClient,
  emptyDraft,
  followMetadata,
  hasAdvancedOidc,
  type ClientDraft,
} from "@/lib/client-form";
import { formatDate } from "@/lib/format";
import { EMAIL_NAME_ID, MFA_METHOD_LABELS, NAME_ID_FORMATS, STANDARD_SCOPES } from "@/lib/labels";
import type { Access, Client, ClientScope, ClientSummary } from "@/lib/types";
import { sameContent } from "@/lib/utils";
import {
  addCertificate,
  applyClientMetadata,
  createClient,
  deleteClient,
  discardClientMetadata,
  refreshClientMetadata,
  removeCertificate,
  rotateClientSecret,
  updateClient,
} from "./actions";

type Secret = { title: string; items: { label: string; value: string }[] } | null;

export function NewClientButton() {
  const { openNew } = useDrawerUrl();
  const stepUp = useStepUp();
  const { t } = useT();
  return (
    <Button onClick={() => stepUp.ensure(openNew, "new=1")}>
      <Plus />
      {t("clients.new", "New client")}
    </Button>
  );
}

export function ClientRowActions({
  realm,
  client,
  writable,
}: Readonly<{
  realm: string;
  client: ClientSummary;
  writable: boolean;
}>) {
  const { openEdit } = useDrawerUrl();
  const { t } = useT();
  return (
    <div className="flex justify-end gap-2">
      <Button variant="secondary" size="xs" onClick={() => openEdit(client.id)}>
        {writable && client.managed_by !== "config" ? t("common.edit", "Edit") : t("common.view", "View")}
      </Button>
      {writable && client.managed_by !== "config" && (
        <ConfirmAction
          trigger={t("common.delete", "Delete")}
          title={t("clients.delete.title", "Delete {name}?", { name: client.name })}
          description={t(
            "clients.delete.text",
            "Users can no longer sign in to this application, and every token it holds is revoked. This cannot be undone.",
          )}
          confirmLabel={t("clients.delete.confirm", "Delete client")}
          success={t("clients.delete.done", "Client deleted")}
          action={() => deleteClient(realm, client.id)}
        />
      )}
    </div>
  );
}

export function ClientDrawer({
  realm,
  mode,
  client,
  writable,
  roles,
  groups,
  scopes,
  mfaMethods,
  canReadAccess,
  canSuspend = false,
}: Readonly<{
  realm: string;
  mode: "create" | "edit" | null;
  client: Client | null;
  writable: boolean;
  roles: Access[];
  groups: Access[];
  scopes: ClientScope[];
  mfaMethods: string[];
  canReadAccess: boolean;
  /** timeout:write: the footer offers "Suspend…" (Timeouts page). */
  canSuspend?: boolean;
}>) {
  const { close, openEdit } = useDrawerUrl();
  const { run, pending } = useAction();
  const { t, tm, locale } = useT();
  const [draft, setDraft] = useState<ClientDraft>(() => (client ? draftFromClient(client) : emptyDraft()));
  const [secret, setSecret] = useState<Secret>(null);
  const [showAdvanced, setShowAdvanced] = useState(() => (client ? hasAdvancedOidc(draftFromClient(client)) : false));
  const [fieldError, setFieldError] = useState<{ field?: string; message: string } | null>(null);
  const managed = client?.managed_by === "config";
  const intent = mode === "create" ? "new=1" : client ? `edit=${client.id}` : undefined;
  const { locked, banner } = useEditLock({ canWrite: writable, managedByConfig: managed, intent });

  // A new item opened: start from its values.
  const key = mode === "create" ? "new" : (client?.id ?? "");
  const [lastKey, setLastKey] = useState(key);
  if (key !== lastKey) {
    setLastKey(key);
    setDraft(client ? draftFromClient(client) : emptyDraft());
    setShowAdvanced(client ? hasAdvancedOidc(draftFromClient(client)) : false);
    setFieldError(null);
  }

  const set = <K extends keyof ClientDraft>(k: K, v: ClientDraft[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const bodyMode = mode === "create" ? "create" : "update";
  const dirty = !sameContent(
    clientBody(draft, bodyMode),
    clientBody(client ? draftFromClient(client) : emptyDraft(), bodyMode),
  );
  const isOidc = draft.protocol === "oidc";
  const scopeChoices = scopes.filter((s) => s.protocol === "both" || s.protocol === draft.protocol);

  // An error under "Advanced" opens it: it would sit out of sight.
  function failed(r: { field?: string; message: string }) {
    if (r.field && ADVANCED_SLOTS.has(r.field)) setShowAdvanced(true);
    setFieldError({ field: r.field, message: r.message });
  }

  async function save() {
    setFieldError(null);
    if (mode === "create") {
      const r = await run(() => createClient(realm, clientBody(draft, "create")), { quiet: true, intent });
      if (!r.ok) return failed(r);
      if (r.data.secret) {
        setSecret({
          title: t("clients.ready", "{name} is ready", { name: r.data.client.name }),
          items: [
            { label: t("clients.field.client_id", "Client ID"), value: r.data.client.client_id ?? "" },
            { label: t("clients.field.secret", "Client secret"), value: r.data.secret },
          ],
        });
      }
      openEdit(r.data.client.id);
      return;
    }
    if (!client) return;
    const r = await run(() => updateClient(realm, client.id, clientBody(draft, "update")), {
      quiet: true,
      success: t("clients.saved", "Client saved"),
      intent,
    });
    if (!r.ok) return failed(r);
    // What the server stored (a re-encoded certificate...) becomes the draft, unless the admin typed meanwhile.
    setDraft((d) => (d === draft ? draftFromClient(r.data) : d));
  }

  const err = (field: string) => (fieldError?.field === field ? fieldError.message : undefined);

  return (
    <>
      <Drawer
        open={mode !== null}
        onClose={close}
        dirty={dirty}
        width="lg"
        title={mode === "create" ? t("clients.new", "New client") : (client?.name ?? t("clients.client", "Client"))}
        description={
          mode === "create"
            ? t("clients.new_description", "An application that signs its users in with this realm.")
            : client && (
                <span className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={client.status} />
                  {managed && <Badge tone="neutral">{t("status.managed_by_config", "Managed by config")}</Badge>}
                  <span>
                    {t("common.created_on", "Created {date}", { date: formatDate(client.created_at, locale) })}
                  </span>
                </span>
              )
        }
        footer={
          <>
            <Button onClick={save} loading={pending} disabled={locked || pending}>
              {pending
                ? t("common.saving", "Saving…")
                : mode === "create"
                  ? t("clients.create", "Create client")
                  : t("common.save", "Save")}
            </Button>
            <Button variant="secondary" onClick={close}>
              {t("common.cancel", "Cancel")}
            </Button>
            {mode === "edit" && client && canSuspend && client.client_id !== "sso-admin" && (
              <SuspendLink className="ml-auto" realm={realm} type="client" id={client.id} name={client.name} />
            )}
          </>
        }
      >
        {banner}
        {fieldError && !FIELD_SLOTS.has(fieldError.field ?? "") && <Banner tone="danger">{fieldError.message}</Banner>}

        <fieldset disabled={locked} className="space-y-5">
          <Field label={t("clients.field.name", "Name")} htmlFor="c-name" error={err("name")}>
            <Input
              id="c-name"
              autoFocus={mode === "create"}
              value={draft.name}
              onChange={(e) => set("name", e.target.value)}
              placeholder={t("common.example", "e.g. {value}", { value: "Payroll" })}
            />
          </Field>

          <div className="flex flex-wrap items-end justify-between gap-4">
            {mode === "create" ? (
              <Field label={t("clients.field.protocol", "Protocol")}>
                <Segmented
                  label={t("clients.field.protocol", "Protocol")}
                  value={draft.protocol}
                  disabled={locked}
                  onChange={(p) => setDraft((d) => ({ ...d, protocol: p, scopes: [] }))}
                  options={[
                    { value: "oidc", label: "OIDC" },
                    { value: "saml2", label: "SAML 2.0" },
                  ]}
                />
              </Field>
            ) : (
              // Fixed at creation: plain text, not a control that looks broken.
              <Field
                label={t("clients.field.protocol", "Protocol")}
                hint={t("clients.field.set_at_creation", "Set at creation.")}
              >
                <p className="text-[14px] font-medium">{draft.protocol === "oidc" ? "OIDC" : "SAML 2.0"}</p>
              </Field>
            )}
            <Field label={t("clients.field.status", "Status")}>
              <TogglePill
                checked={draft.active}
                onCheckedChange={locked ? undefined : (v) => set("active", v)}
                onLabel={t("status.active", "Active")}
                offLabel={t("status.disabled", "Disabled")}
                label={t("status.active", "Active")}
              />
            </Field>
          </div>

          {isOidc ? (
            <OidcFields
              draft={draft}
              set={set}
              mode={mode}
              client={client}
              roles={roles}
              locked={locked}
              err={err}
              advancedOpen={showAdvanced}
              onAdvancedOpen={setShowAdvanced}
            />
          ) : (
            <SamlFields draft={draft} set={set} mode={mode} err={err} />
          )}

          <Field
            label={t("clients.field.scopes", "Client scopes")}
            hint={t(
              "clients.field.scopes_hint",
              "Extra claim sets this client receives. Required: always granted; optional: only when asked for.",
            )}
          >
            {scopeChoices.length === 0 ? (
              <p className="text-[13px] text-text-muted">
                {t("clients.no_scope", "No client scope for this protocol yet.")}
              </p>
            ) : (
              <div className="divide-y divide-border rounded-lg border border-border">
                {scopeChoices.map((s) => {
                  const chosen = draft.scopes.find((c) => c.id === s.id);
                  return (
                    <div key={s.id} className="flex items-center justify-between gap-3 px-3 py-2">
                      <CheckboxField
                        id={`scope-${s.id}`}
                        label={s.name}
                        checked={!!chosen}
                        onCheckedChange={(v) =>
                          set(
                            "scopes",
                            v
                              ? [...draft.scopes, { id: s.id, required: s.is_default }]
                              : draft.scopes.filter((c) => c.id !== s.id),
                          )
                        }
                      />
                      {chosen && (
                        <TogglePill
                          checked={chosen.required}
                          onLabel={t("clients.scope.required", "Required")}
                          offLabel={t("clients.scope.optional", "Optional")}
                          label={t("clients.scope.required_label", "{name} required", { name: s.name })}
                          onCheckedChange={
                            locked
                              ? undefined
                              : (v) =>
                                  set(
                                    "scopes",
                                    draft.scopes.map((c) => (c.id === s.id ? { ...c, required: v } : c)),
                                  )
                          }
                        />
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </Field>

          <div className="space-y-4 rounded-lg border border-border p-4">
            <p className="text-[13px] font-semibold">{t("clients.access.title", "Access")}</p>
            {!canReadAccess && (
              <p className="text-[12px] text-text-muted">
                {t("clients.access.hidden", "Roles and groups are hidden: you may not read them.")}
              </p>
            )}
            <Field
              label={t("clients.access.roles", "Allowed roles")}
              hint={t(
                "clients.access.roles_hint",
                "Users with one of these roles or groups may sign in. No role and no group: nobody may.",
              )}
            >
              <ChipSelect
                label={t("clients.access.roles", "Allowed roles")}
                options={roles}
                value={draft.roleIds}
                onChange={(v) => set("roleIds", v)}
                disabled={locked}
                empty={t("clients.access.no_role", "No role in this realm.")}
              />
            </Field>
            <Field
              label={t("clients.access.groups", "Allowed groups")}
              hint={t("clients.access.groups_hint", "Members of one of these groups may sign in too.")}
            >
              <ChipSelect
                label={t("clients.access.groups", "Allowed groups")}
                options={groups}
                value={draft.groupIds}
                onChange={(v) => set("groupIds", v)}
                disabled={locked}
                empty={t("clients.access.no_group", "No group in this realm.")}
              />
            </Field>
            <CheckboxField
              id="c-consent"
              label={t("clients.consent", "Show the consent screen")}
              hint={t(
                "clients.consent_hint",
                "Users approve what this application receives the first time (and when it asks for more).",
              )}
              checked={draft.requireConsent}
              onCheckedChange={(v) => set("requireConsent", v === true)}
            />
          </div>

          <div className="space-y-4 rounded-lg border border-border p-4">
            <p className="text-[13px] font-semibold">{t("clients.mfa.title", "Multi-factor authentication")}</p>
            <Field
              label={t("clients.mfa.policy", "Policy")}
              htmlFor="c-mfa-policy"
              hint={t("clients.mfa.policy_hint", "The strictest of the realm, client and role policies applies.")}
            >
              <NativeSelect
                id="c-mfa-policy"
                value={draft.mfaPolicy}
                onChange={(e) => set("mfaPolicy", e.target.value as ClientDraft["mfaPolicy"])}
              >
                <option value="inherit">{t("clients.mfa.inherit", "Inherit (realm and role policies)")}</option>
                <option value="required">{t("clients.mfa.required", "Always require a second factor")}</option>
              </NativeSelect>
            </Field>
            <Field
              label={t("clients.mfa.methods", "Accepted methods")}
              hint={t("clients.mfa.methods_hint", "None selected: any enrolled method.")}
            >
              <ChipSelect
                label={t("clients.mfa.methods_label", "Accepted MFA methods")}
                options={mfaMethods.map((id) => {
                  const label = MFA_METHOD_LABELS[id];
                  return { id, name: label ? tm(label) : id };
                })}
                value={draft.mfaMethods}
                onChange={(v) => set("mfaMethods", v)}
                disabled={locked}
              />
            </Field>
          </div>
        </fieldset>

        {!isOidc && (
          <fieldset disabled={locked}>
            <Advanced open={showAdvanced} onOpenChange={setShowAdvanced}>
              <SamlAdvanced draft={draft} set={set} launchUrl={client?.saml?.idp_initiated_url} />
            </Advanced>
          </fieldset>
        )}

        {mode === "edit" && client && (
          <EditOnlySections
            realm={realm}
            client={client}
            locked={locked}
            onMetadata={(c) => setDraft((d) => followMetadata(d, client, c))}
            onSecret={(value) =>
              setSecret({
                title: t("clients.secret.new", "New client secret"),
                items: [
                  { label: t("clients.field.client_id", "Client ID"), value: client.client_id ?? "" },
                  { label: t("clients.field.secret", "Client secret"), value },
                ],
              })
            }
          />
        )}
      </Drawer>

      <SecretOnceDialog
        open={!!secret}
        title={secret?.title ?? ""}
        description={t("clients.secret.configure", "Configure the application with these values.")}
        items={secret?.items ?? []}
        onDone={() => setSecret(null)}
      />
    </>
  );
}

// Fields shown next to their input; any other error (role_ids, group_ids...) is a banner.
// The err("...") slots under "Advanced" (OidcFields).
const ADVANCED_SLOTS = new Set([
  "access_token_ttl",
  "id_token_ttl",
  "refresh_token_ttl",
  "refresh_token_reuse_interval",
]);

// Keep in step with the err("...") calls below, or an error shows twice.
const FIELD_SLOTS = new Set([
  "name",
  "client_id",
  "grant_types",
  "redirect_uris",
  "post_logout_redirect_uris",
  "access_token_ttl",
  "id_token_ttl",
  "refresh_token_ttl",
  "refresh_token_reuse_interval",
  "entity_id",
  "acs_url",
  "name_id_format",
  "certificates",
]);

type SetFn = <K extends keyof ClientDraft>(k: K, v: ClientDraft[K]) => void;

/** Index + URL rows; a new row takes the next free index. */
/**
 * What is rarely changed, folded away. A native <details>: it needs no script
 * and a keyboard opens it. Controlled, so the drawer can open it for a value
 * that is set or an error inside.
 */
function Advanced({
  open,
  onOpenChange,
  children,
}: Readonly<{ open: boolean; onOpenChange: (open: boolean) => void; children: React.ReactNode }>) {
  const { t } = useT();
  return (
    <details
      open={open}
      onToggle={(e) => onOpenChange(e.currentTarget.open)}
      className="group rounded-lg border border-border"
    >
      <summary className="flex cursor-pointer list-none items-center gap-1.5 rounded-lg px-3 py-2.5 text-[13px] font-medium text-accent outline-none select-none focus-visible:ring-[3px] focus-visible:ring-accent-soft [&::-webkit-details-marker]:hidden">
        <ChevronDown className="size-4 transition-transform group-open:rotate-180" />
        {t("clients.advanced", "Advanced")}
      </summary>
      <div className="space-y-5 border-t border-border p-3 pt-4">{children}</div>
    </details>
  );
}

function AcsEndpointList({
  value,
  onChange,
}: Readonly<{
  value: ClientDraft["acsEndpoints"];
  onChange: (v: ClientDraft["acsEndpoints"]) => void;
}>) {
  const { t } = useT();
  const next = value.reduce((m, e) => Math.max(m, (Number(e.index) || 0) + 1), 0);
  return (
    <div className="space-y-2">
      {value.map((row, i) => (
        <div key={row.id} className="flex gap-2">
          <Input
            id={i === 0 ? "c-acs-idx" : undefined}
            placeholder="0"
            className="w-20 font-mono text-[13px]"
            inputMode="numeric"
            aria-label={t("clients.field.acs_index", "Index")}
            value={row.index}
            onChange={(e) => onChange(value.map((r, j) => (j === i ? { ...r, index: e.target.value } : r)))}
          />
          <Input
            className="font-mono text-[13px]"
            aria-label={t("clients.field.acs", "ACS URL")}
            value={row.url}
            placeholder={t("common.example", "e.g. {value}", { value: "https://eu.sp.example.com/saml/acs" })}
            onChange={(e) => onChange(value.map((r, j) => (j === i ? { ...r, url: e.target.value } : r)))}
          />
          <Button
            type="button"
            variant="ghost"
            aria-label={t("clients.field.remove_uri", "Remove")}
            onClick={() => onChange(value.filter((_, j) => j !== i))}
          >
            <X className="size-4" />
          </Button>
        </div>
      ))}
      <Button type="button" variant="ghost" onClick={() => onChange([...value, acsRow(String(next))])}>
        <Plus className="size-4" />
        {t("clients.field.acs_add", "Add an ACS")}
      </Button>
    </div>
  );
}

function OidcFields({
  draft,
  set,
  mode,
  client,
  roles,
  locked,
  err,
  advancedOpen,
  onAdvancedOpen,
}: Readonly<{
  draft: ClientDraft;
  set: SetFn;
  mode: "create" | "edit" | null;
  client: Client | null;
  roles: Access[];
  locked: boolean;
  err: (f: string) => string | undefined;
  advancedOpen: boolean;
  onAdvancedOpen: (open: boolean) => void;
}>) {
  const { t } = useT();
  const has = (g: string) => draft.grantTypes.includes(g);
  const toggle = (g: string, on: boolean) =>
    set("grantTypes", on ? [...draft.grantTypes, g] : draft.grantTypes.filter((x) => x !== g));
  const grants = [
    { id: "authorization_code", label: t("clients.grant.code", "Authorization code (users sign in)") },
    { id: "refresh_token", label: t("clients.grant.refresh", "Refresh token") },
    // RFC 8628: the name the protocol gives it.
    {
      id: "urn:ietf:params:oauth:grant-type:device_code",
      label: t("clients.grant.device_code", "Device code (TV, command line: no redirect URI)"),
    },
    ...(draft.isPublic
      ? []
      : [
          {
            id: "client_credentials",
            label: t("clients.grant.client_credentials", "Client credentials (service account)"),
          },
          // RFC 8693.
          {
            id: "urn:ietf:params:oauth:grant-type:token-exchange",
            label: t("clients.grant.token_exchange", "Token exchange (an API calling another one on behalf of a user)"),
          },
        ]),
  ];
  return (
    <>
      <Field
        label={t("clients.field.client_id", "Client ID")}
        htmlFor="c-client-id"
        optional={mode === "create"}
        hint={
          mode === "create" ? t("clients.field.client_id_hint", "Leave empty to derive it from the name.") : undefined
        }
        error={err("client_id")}
      >
        {mode === "create" ? (
          <Input
            id="c-client-id"
            className="font-mono"
            value={draft.clientId}
            onChange={(e) => set("clientId", e.target.value)}
            placeholder={t("common.example", "e.g. {value}", { value: "payroll" })}
          />
        ) : (
          <CopyField value={client?.client_id ?? ""} />
        )}
      </Field>

      <Field label={t("clients.field.type", "Client type")}>
        {mode === "create" ? (
          <Segmented
            label={t("clients.field.type", "Client type")}
            value={draft.isPublic ? "public" : "confidential"}
            onChange={(v) => set("isPublic", v === "public")}
            options={[
              { value: "confidential", label: t("clients.type.confidential", "Confidential (server)") },
              { value: "public", label: t("clients.type.public", "Public (SPA, mobile)") },
            ]}
          />
        ) : (
          // Fixed at creation (a secret cannot be added to, nor taken from, an app already out there).
          <p className="text-[14px] font-medium">
            {draft.isPublic
              ? t("clients.type.public", "Public (SPA, mobile)")
              : t("clients.type.confidential", "Confidential (server)")}
          </p>
        )}
        <p className="mt-1.5 text-[12px] text-text-muted">
          {draft.isPublic
            ? t("clients.type.public_hint", "No secret: a browser or phone app cannot keep one. PKCE is mandatory.")
            : t("clients.type.confidential_hint", "Has a secret, kept on the application's server.")}
          {mode !== "create" && ` ${t("clients.field.set_at_creation", "Set at creation.")}`}
        </p>
      </Field>

      <Field label={t("clients.field.grants", "Grant types")} error={err("grant_types")}>
        <div className="space-y-2">
          {grants.map((g) => (
            <CheckboxField
              key={g.id}
              id={`grant-${g.id}`}
              label={g.label}
              checked={has(g.id)}
              onCheckedChange={(v) => toggle(g.id, v === true)}
            />
          ))}
        </div>
      </Field>

      {!draft.isPublic && has("client_credentials") && (
        <Field
          label={t("clients.service.roles", "Service account roles")}
          hint={t(
            "clients.service.roles_hint",
            "The application's own tokens (client_credentials) get the scopes of these roles.",
          )}
        >
          <ChipSelect
            label={t("clients.service.roles", "Service account roles")}
            options={roles}
            value={draft.serviceRoleIds}
            onChange={(v) => set("serviceRoleIds", v)}
            disabled={locked}
            empty={t("clients.access.no_role", "No role in this realm.")}
          />
        </Field>
      )}

      {has("authorization_code") && (
        <>
          <Field
            label={t("clients.field.redirect_uris", "Redirect URIs")}
            htmlFor="c-redirect"
            hint={t(
              "clients.field.redirect_uris_hint",
              "One per line, exact match (no wildcard). https, or http on localhost.",
            )}
            error={err("redirect_uris")}
          >
            <UriList
              id="c-redirect"
              value={draft.redirectUris}
              onChange={(v) => set("redirectUris", v)}
              placeholder={t("common.example", "e.g. {value}", { value: "https://payroll.example.com/auth/callback" })}
            />
          </Field>
          <Field
            label={t("clients.field.logout_uris", "Post-logout redirect URIs")}
            htmlFor="c-logout"
            optional
            hint={t("clients.field.logout_uris_hint", "Where users may land after signing out (one per line).")}
            error={err("post_logout_redirect_uris")}
          >
            <UriList
              id="c-logout"
              placeholder={t("common.example", "e.g. {value}", { value: "https://payroll.example.com/signed-out" })}
              value={draft.postLogoutUris}
              onChange={(v) => set("postLogoutUris", v)}
            />
          </Field>
        </>
      )}

      <Field
        label={t("clients.field.standard_scopes", "Standard scopes")}
        hint={t(
          "clients.field.standard_scopes_hint",
          "openid is always on: it makes the request an OpenID Connect one.",
        )}
      >
        <ChipSelect
          label={t("clients.field.standard_scopes", "Standard scopes")}
          options={STANDARD_SCOPES.map((s) => ({ id: s, name: s }))}
          value={draft.standardScopes}
          onChange={(v) => set("standardScopes", v.includes("openid") ? v : ["openid", ...v])}
        />
      </Field>

      <Advanced open={advancedOpen} onOpenChange={onAdvancedOpen}>
        {has("authorization_code") && (
          <>
            <Field
              label={t("clients.field.web_origins", "Web origins")}
              htmlFor="c-origins"
              optional
              hint={t(
                "clients.field.web_origins_hint",
                "Browser origins allowed to call the token endpoints (CORS), one per line. Empty: the origins of the redirect URIs.",
              )}
            >
              <UriList
                id="c-origins"
                placeholder={t("common.example", "e.g. {value}", { value: "https://payroll.example.com" })}
                value={draft.webOrigins}
                onChange={(v) => set("webOrigins", v)}
              />
            </Field>
            <Field
              label={t("clients.field.backchannel_uri", "Back-channel logout URI")}
              htmlFor="c-backchannel"
              optional
              hint={t(
                "clients.field.backchannel_uri_hint",
                "https. The server posts a logout token here when a session of this app ends.",
              )}
            >
              <Input
                id="c-backchannel"
                className="font-mono"
                value={draft.backchannelUri}
                onChange={(e) => set("backchannelUri", e.target.value)}
                placeholder={t("common.example", "e.g. {value}", {
                  value: "https://payroll.example.com/oidc/backchannel",
                })}
              />
            </Field>
            <Field
              label={t("clients.field.frontchannel_uri", "Front-channel logout URI")}
              htmlFor="c-frontchannel"
              optional
              hint={t(
                "clients.field.frontchannel_uri_hint",
                "A page of this app, loaded in a hidden frame when the user signs out in the browser. Same origin as a redirect URI.",
              )}
            >
              <Input
                id="c-frontchannel"
                className="font-mono"
                value={draft.frontchannelUri}
                onChange={(e) => set("frontchannelUri", e.target.value)}
                placeholder={t("common.example", "e.g. {value}", {
                  value: "https://payroll.example.com/oidc/front-logout",
                })}
              />
            </Field>
          </>
        )}

        {!draft.isPublic && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t("clients.field.auth_method", "Token endpoint auth method")} htmlFor="c-auth">
              <NativeSelect id="c-auth" value={draft.authMethod} onChange={(e) => set("authMethod", e.target.value)}>
                <option value="client_secret_basic">client_secret_basic</option>
                <option value="client_secret_post">client_secret_post</option>
                <option value="private_key_jwt">private_key_jwt</option>
              </NativeSelect>
            </Field>
            <div className="flex items-end pb-2.5">
              <CheckboxField
                id="c-pkce"
                label={t("clients.field.pkce", "Require PKCE")}
                checked={draft.requirePkce}
                onCheckedChange={(v) => set("requirePkce", v === true)}
              />
            </div>
          </div>
        )}

        <CheckboxField
          id="c-par"
          label={t("clients.field.par", "Require pushed authorization requests (PAR)")}
          hint={t(
            "clients.field.par_hint",
            "The application must post its sign-in requests to /par first (RFC 9126). The realm can require it of every client.",
          )}
          checked={draft.requirePar}
          onCheckedChange={(v) => set("requirePar", v === true)}
        />

        <CheckboxField
          id="c-dpop"
          label={t("clients.field.dpop", "Require DPoP-bound tokens")}
          hint={t(
            "clients.field.dpop_hint",
            "Every token request must carry a DPoP proof (RFC 9449): a stolen token is useless without the application's key.",
          )}
          checked={draft.requireDpop}
          onCheckedChange={(v) => set("requireDpop", v === true)}
        />

        {!draft.isPublic && draft.authMethod === "private_key_jwt" && (
          <>
            <Field
              label={t("clients.field.jwks", "Public keys (JWKS)")}
              htmlFor="c-jwks"
              hint={t(
                "clients.field.jwks_hint",
                "The client's public RSA keys (RS256) as a JWK set, or give the URL below. It signs a JWT instead of sending a secret.",
              )}
            >
              <Textarea
                id="c-jwks"
                rows={4}
                className="font-mono text-[12px]"
                value={draft.jwks}
                onChange={(e) => set("jwks", e.target.value)}
                placeholder='{"keys": [{"kty": "RSA", "kid": "…", "n": "…", "e": "AQAB"}]}'
              />
            </Field>
            <Field
              label={t("clients.field.jwks_uri", "Or the URL of its keys (jwks_uri)")}
              htmlFor="c-jwks-uri"
              hint={t(
                "clients.field.jwks_uri_hint",
                "A public https URL: the client can rotate its keys without you. Read again every 5 minutes.",
              )}
            >
              <Input
                id="c-jwks-uri"
                className="font-mono"
                value={draft.jwksUri}
                onChange={(e) => set("jwksUri", e.target.value)}
                placeholder={t("common.example", "e.g. {value}", {
                  value: "https://app.example.com/.well-known/jwks.json",
                })}
              />
            </Field>
          </>
        )}

        <div className="grid gap-4 sm:grid-cols-3">
          <Field
            label={t("clients.field.access_ttl", "Access token (min)")}
            htmlFor="c-at"
            hint={t("clients.field.access_ttl_hint", "Empty: 5 min by default.")}
            error={err("access_token_ttl")}
          >
            <Input
              id="c-at"
              placeholder="5"
              inputMode="decimal"
              value={draft.accessTtlMinutes}
              onChange={(e) => set("accessTtlMinutes", e.target.value)}
            />
          </Field>
          <Field
            label={t("clients.field.id_ttl", "ID token (min)")}
            htmlFor="c-it"
            hint={t("clients.field.id_ttl_hint", "Empty: 1 h by default.")}
            error={err("id_token_ttl")}
          >
            <Input
              id="c-it"
              placeholder="60"
              inputMode="decimal"
              value={draft.idTtlMinutes}
              onChange={(e) => set("idTtlMinutes", e.target.value)}
            />
          </Field>
          <Field
            label={t("clients.field.refresh_ttl", "Refresh token (days)")}
            htmlFor="c-rt"
            hint={t("clients.field.refresh_ttl_hint", "Empty: 30 days by default.")}
            error={err("refresh_token_ttl")}
          >
            <Input
              id="c-rt"
              placeholder="30"
              inputMode="decimal"
              value={draft.refreshTtlDays}
              onChange={(e) => set("refreshTtlDays", e.target.value)}
            />
          </Field>
        </div>
        <Field
          label={t("clients.field.reuse_interval", "Refresh token reuse (seconds)")}
          htmlFor="c-rti"
          hint={t(
            "clients.field.reuse_interval_hint",
            "A used refresh token still works this long, for an app whose response got lost. Empty: off. 10 at most.",
          )}
          error={err("refresh_token_reuse_interval")}
        >
          <Input
            id="c-rti"
            placeholder={t("common.example", "e.g. {value}", { value: "5" })}
            inputMode="numeric"
            className="sm:w-1/3"
            value={draft.reuseIntervalSeconds}
            onChange={(e) => set("reuseIntervalSeconds", e.target.value)}
          />
        </Field>
      </Advanced>
    </>
  );
}

function SamlFields({
  draft,
  set,
  mode,
  err,
}: Readonly<{
  draft: ClientDraft;
  set: SetFn;
  mode: "create" | "edit" | null;
  err: (f: string) => string | undefined;
}>) {
  const { t, tm } = useT();
  return (
    <>
      <Field
        label={t("clients.field.entity_id", "Entity ID")}
        htmlFor="c-entity"
        hint={t("clients.field.entity_id_hint", "The service provider's identifier, from its metadata.")}
        error={err("entity_id")}
      >
        <Input
          id="c-entity"
          className="font-mono text-[13px]"
          value={draft.entityId}
          onChange={(e) => set("entityId", e.target.value)}
          placeholder={t("common.example", "e.g. {value}", { value: "https://sp.example.com/saml/metadata" })}
        />
      </Field>
      <Field
        label={t("clients.field.acs", "ACS URL")}
        htmlFor="c-acs"
        hint={t("clients.field.acs_hint", "Assertion Consumer Service: where the IdP posts the response.")}
        error={err("acs_url")}
      >
        <Input
          id="c-acs"
          className="font-mono text-[13px]"
          value={draft.acsUrl}
          onChange={(e) => set("acsUrl", e.target.value)}
          placeholder={t("common.example", "e.g. {value}", { value: "https://sp.example.com/saml/acs" })}
        />
      </Field>
      <Field
        label={t("clients.field.acs_endpoints", "Indexed ACS")}
        htmlFor="c-acs-idx"
        hint={t(
          "clients.field.acs_endpoints_hint",
          "Other ACS a request may name, by URL or index. Without one, the response goes to the ACS URL above.",
        )}
      >
        <AcsEndpointList value={draft.acsEndpoints} onChange={(v) => set("acsEndpoints", v)} />
      </Field>
      <Field
        label={t("clients.field.nameid", "NameID format")}
        htmlFor="c-nameid"
        error={err("name_id_format")}
        hint={
          draft.nameIdFormat === EMAIL_NAME_ID
            ? t(
                "clients.field.nameid_email_hint",
                "The service provider gets the user's e-mail address: if the address changes, it sees a new user. Prefer Persistent.",
              )
            : undefined
        }
      >
        <NativeSelect id="c-nameid" value={draft.nameIdFormat} onChange={(e) => set("nameIdFormat", e.target.value)}>
          {NAME_ID_FORMATS.map((f) => (
            <option key={f.value} value={f.value}>
              {tm(f.label)}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {mode === "create" && (
        <>
          <CheckboxField
            id="c-pairwise"
            label={t("clients.field.pairwise", "Pairwise identifier")}
            hint={t(
              "clients.field.pairwise_hint",
              "This service provider gets its own persistent NameID per user: it cannot be matched with other providers.",
            )}
            checked={draft.pairwise}
            onCheckedChange={(v) => set("pairwise", v === true)}
          />
          <Field
            label={t("clients.field.certificate", "Signing certificate (PEM)")}
            htmlFor="c-cert"
            optional
            hint={t(
              "clients.field.certificate_hint",
              "The service provider's certificate, to verify its signed requests. More can be added later (rotation).",
            )}
            error={err("certificates")}
          >
            <Textarea
              id="c-cert"
              className="font-mono text-[12px]"
              rows={4}
              value={draft.certificatePem}
              onChange={(e) => set("certificatePem", e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
          </Field>
        </>
      )}
    </>
  );
}

function SamlAdvanced({ draft, set, launchUrl }: Readonly<{ draft: ClientDraft; set: SetFn; launchUrl?: string }>) {
  const { t } = useT();
  return (
    <div className="space-y-4">
      <Field
        label={t("clients.saml.slo", "SLO URL")}
        htmlFor="c-slo"
        optional
        hint={t("clients.saml.slo_hint", "Single Logout endpoint of the service provider.")}
      >
        <Input
          id="c-slo"
          placeholder={t("common.example", "e.g. {value}", { value: "https://sp.example.com/saml/logout" })}
          className="font-mono text-[13px]"
          value={draft.sloUrl}
          onChange={(e) => set("sloUrl", e.target.value)}
        />
      </Field>
      <Field label={t("clients.saml.relay_state", "Default RelayState")} htmlFor="c-relay" optional>
        <Input
          id="c-relay"
          placeholder={t("common.example", "e.g. {value}", { value: "https://sp.example.com/home" })}
          value={draft.relayState}
          onChange={(e) => set("relayState", e.target.value)}
        />
      </Field>
      <CheckboxField
        id="c-idp-init"
        label={t("clients.saml.idp_initiated", "Open from the application portal")}
        hint={t(
          "clients.saml.idp_initiated_hint",
          "Users open it from their account, without an AuthnRequest; the response goes to the default ACS. Turn on only if the service provider accepts unsolicited responses.",
        )}
        checked={draft.idpInitiated}
        onCheckedChange={(v) => set("idpInitiated", v === true)}
      />
      {draft.idpInitiated && launchUrl && (
        <Field
          label={t("clients.saml.idp_initiated_url", "Launch URL")}
          hint={t(
            "clients.saml.idp_initiated_url_hint",
            "For a portal outside this server. A RelayState parameter may name a page of the application.",
          )}
        >
          <CopyField value={launchUrl} />
        </Field>
      )}
      <Field
        label={t("clients.saml.encryption_cert", "Encryption certificate (PEM)")}
        htmlFor="c-enc-cert"
        optional
        hint={t(
          "clients.saml.encryption_cert_hint",
          "RSA certificate of the service provider: assertions are then encrypted for it (AES-256-GCM). Empty: not encrypted.",
        )}
      >
        <Textarea
          id="c-enc-cert"
          className="font-mono text-[12px]"
          rows={4}
          value={draft.encryptionCertificate}
          onChange={(e) => set("encryptionCertificate", e.target.value)}
          placeholder="-----BEGIN CERTIFICATE-----"
        />
      </Field>
      <Field
        label={t("clients.saml.metadata_url", "Metadata URL")}
        htmlFor="c-metadata-url"
        optional
        hint={t(
          "clients.saml.metadata_url_hint",
          "https URL of the provider's metadata, fetched again periodically (Settings > Security) to follow its certificates. Empty: never.",
        )}
      >
        <Input
          id="c-metadata-url"
          className="font-mono text-[13px]"
          value={draft.metadataUrl}
          onChange={(e) => set("metadataUrl", e.target.value)}
          placeholder="https://sp.example.com/saml/metadata"
        />
      </Field>
      {draft.metadataUrl.trim() !== "" && (
        <span className="flex items-center gap-2 text-[13px]">
          {t("clients.saml.metadata_auto", "Apply changes automatically")}
          <TogglePill
            checked={draft.metadataAutoApply}
            onCheckedChange={(v) => set("metadataAutoApply", v)}
            onLabel={t("common.yes", "Yes")}
            offLabel={t("clients.saml.metadata_review", "No, review them")}
            label={t("clients.saml.metadata_auto", "Apply changes automatically")}
          />
        </span>
      )}
      <div className="flex flex-wrap gap-6 text-[13px]">
        <span className="flex items-center gap-2">
          {t("clients.saml.assertion_signed", "Assertion signed")}{" "}
          <TogglePill
            checked
            onLabel={t("clients.saml.always", "Always")}
            offLabel={t("common.no", "No")}
            label={t("clients.saml.assertion_signed", "Assertion signed")}
          />
        </span>
        <span className="flex items-center gap-2">
          {t("clients.saml.response_signed", "Response signed")}
          <TogglePill
            checked={draft.wantResponseSigned}
            onCheckedChange={(v) => set("wantResponseSigned", v)}
            onLabel={t("common.yes", "Yes")}
            offLabel={t("common.no", "No")}
            label={t("clients.saml.response_signed", "Response signed")}
          />
        </span>
      </div>
    </div>
  );
}

/** Secret rotation and certificates: immediate actions, outside Save. */
function EditOnlySections({
  realm,
  client,
  locked,
  onSecret,
  onMetadata,
}: Readonly<{
  realm: string;
  client: Client;
  locked: boolean;
  onSecret: (secret: string) => void;
  /** The client as a metadata refresh or apply left it. */
  onMetadata: (client: Client) => void;
}>) {
  const { run, pending } = useAction();
  const { t, locale } = useT();
  const [pem, setPem] = useState("");
  const [notBefore, setNotBefore] = useState("");
  const [notAfter, setNotAfter] = useState("");
  const [adding, setAdding] = useState(false);

  return (
    <div className="space-y-5 border-t border-border pt-5">
      {client.oidc?.client_type === "confidential" && client.oidc.token_endpoint_auth_method !== "private_key_jwt" && (
        <Field
          label={t("clients.field.secret", "Client secret")}
          hint={t(
            "clients.secret.hint",
            "Stored hashed: it cannot be shown again. Regenerate it if it was lost or leaked.",
          )}
        >
          <div className="flex items-center gap-3">
            <code className="flex-1 rounded-sm border border-border bg-surface-alt px-3 py-2 font-mono text-[13px] text-text-muted">
              ••••••••••••••••••••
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
              title={t("clients.secret.regenerate_title", "Regenerate the client secret?")}
              description={t(
                "clients.secret.regenerate_text",
                "The current secret stops working at once: the application fails until it is configured with the new one.",
              )}
              confirmLabel={t("clients.secret.regenerate_confirm", "Regenerate secret")}
              action={() => rotateClientSecret(realm, client.id)}
              onDone={(d) => onSecret(d.secret)}
            />
          </div>
        </Field>
      )}

      {client.saml?.metadata_url && (
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <p className="text-[13px] font-semibold text-text-secondary">
              {t("clients.metadata.title", "Provider metadata")}
            </p>
            {!locked && (
              <Button
                size="xs"
                variant="secondary"
                loading={pending}
                disabled={pending}
                onClick={async () => {
                  const r = await run(() => refreshClientMetadata(realm, client.id), {
                    success: t("clients.metadata.refreshed", "Metadata refreshed"),
                  });
                  if (r.ok) onMetadata(r.data);
                }}
              >
                <RefreshCw className="size-3.5" />
                {t("clients.metadata.refresh", "Refresh now")}
              </Button>
            )}
          </div>
          <p className="text-[12px] text-text-muted">
            {client.saml.metadata_refreshed_at
              ? t("clients.metadata.last", "Last refresh: {date}", {
                  date: formatDate(client.saml.metadata_refreshed_at, locale),
                })
              : t("clients.metadata.never", "Not fetched yet.")}
          </p>
          {client.saml.metadata_error && (
            <Banner tone="danger">
              {t("clients.metadata.error", "The last refresh failed: {error}", { error: client.saml.metadata_error })}
            </Banner>
          )}
          {client.saml.metadata_pending && (
            <Banner tone="warning">
              <p>
                {t("clients.metadata.pending", "The provider published changes, waiting for your review: {changes}.", {
                  changes: (client.saml.metadata_pending_changes ?? []).join(", ") || "-",
                })}
              </p>
              {!locked && (
                <div className="mt-2 flex gap-2">
                  <ConfirmAction
                    trigger={t("clients.metadata.apply", "Apply")}
                    size="xs"
                    title={t("clients.metadata.apply_title", "Apply the provider's metadata?")}
                    description={t(
                      "clients.metadata.apply_text",
                      "Endpoints and certificates of this client change at once. Certificates the provider no longer publishes are removed.",
                    )}
                    confirmLabel={t("clients.metadata.apply", "Apply")}
                    action={() => applyClientMetadata(realm, client.id)}
                    onDone={onMetadata}
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={pending}
                    onClick={() =>
                      run(() => discardClientMetadata(realm, client.id), {
                        success: t("clients.metadata.discarded", "Changes discarded"),
                      })
                    }
                  >
                    {t("clients.metadata.discard", "Discard")}
                  </Button>
                </div>
              )}
            </Banner>
          )}
        </div>
      )}

      {client.saml && (
        <div>
          <div className="mb-2 flex items-center justify-between">
            <p className="text-[13px] font-semibold text-text-secondary">{t("clients.certs.title", "Certificates")}</p>
            {!locked && !adding && (
              <Button size="xs" variant="secondary" onClick={() => setAdding(true)}>
                <Plus className="size-3.5" />
                {t("clients.certs.add_rotate", "Add (rotate)")}
              </Button>
            )}
          </div>
          <div className="space-y-2">
            {client.saml.certificates.length === 0 && (
              <p className="text-[13px] text-text-muted">
                {t("clients.certs.none", "No certificate: signed requests from this provider are refused.")}
              </p>
            )}
            {client.saml.certificates.map((c) => (
              <div key={c.fingerprint} className="rounded-lg border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <code className="truncate font-mono text-[12px]" title={c.fingerprint}>
                    {c.fingerprint.slice(0, 32)}…
                  </code>
                  <StatusBadge status={c.status} />
                </div>
                <p className="mt-1 truncate text-[12px] text-text-muted">{c.subject}</p>
                <div className="mt-1 flex items-center justify-between text-[12px] text-text-muted">
                  <span>
                    {t("clients.certs.valid", "Valid {from} → {to}", {
                      from: formatDate(c.not_before ?? undefined, locale),
                      to: formatDate(c.not_after ?? c.expires_at, locale),
                    })}
                  </span>
                  {!locked && client.saml!.certificates.length > 1 && (
                    <ConfirmAction
                      trigger={t("clients.certs.retire", "Retire")}
                      title={t("clients.certs.retire_title", "Retire this certificate?")}
                      description={t("clients.certs.retire_text", "Requests signed with it are refused from now on.")}
                      confirmLabel={t("clients.certs.retire", "Retire")}
                      action={() => removeCertificate(realm, client.id, c.fingerprint)}
                      success={t("clients.certs.retired", "Certificate retired")}
                    />
                  )}
                </div>
              </div>
            ))}
          </div>
          {adding && (
            <div className="mt-3 space-y-3 rounded-lg border border-border p-3">
              <Field label={t("clients.certs.new", "New certificate (PEM)")} htmlFor="cert-pem">
                <Textarea
                  id="cert-pem"
                  placeholder="-----BEGIN CERTIFICATE-----"
                  className="font-mono text-[12px]"
                  rows={4}
                  value={pem}
                  onChange={(e) => setPem(e.target.value)}
                />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label={t("clients.certs.valid_from", "Valid from")} htmlFor="cert-nb" optional>
                  <Input id="cert-nb" type="date" value={notBefore} onChange={(e) => setNotBefore(e.target.value)} />
                </Field>
                <Field label={t("clients.certs.valid_until", "Valid until")} htmlFor="cert-na" optional>
                  <Input id="cert-na" type="date" value={notAfter} onChange={(e) => setNotAfter(e.target.value)} />
                </Field>
              </div>
              <p className="text-[12px] text-text-muted">
                {t(
                  "clients.certs.rotation",
                  "Rotation: add the new certificate before the provider starts using it; retire the old one afterwards.",
                )}
              </p>
              <div className="flex gap-2">
                <Button
                  size="xs"
                  loading={pending}
                  disabled={pending || !pem.trim()}
                  onClick={async () => {
                    const r = await run(
                      () =>
                        addCertificate(realm, client.id, {
                          pem: pem.trim(),
                          not_before: notBefore ? new Date(notBefore).toISOString() : null,
                          not_after: notAfter ? new Date(notAfter).toISOString() : null,
                        }),
                      { success: t("clients.certs.added", "Certificate added") },
                    );
                    if (r.ok) {
                      setAdding(false);
                      setPem("");
                      setNotBefore("");
                      setNotAfter("");
                    }
                  }}
                >
                  {t("clients.certs.add", "Add certificate")}
                </Button>
                <Button size="xs" variant="secondary" onClick={() => setAdding(false)}>
                  {t("common.cancel", "Cancel")}
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      {client.attribute_mappings && Object.keys(client.attribute_mappings).length > 0 && (
        <Field
          label={t("clients.mappings", "Attribute mappings")}
          hint={t("clients.mappings_hint", "Set by the configuration file or the CLI; read-only here.")}
        >
          <pre className="overflow-x-auto rounded-lg border border-border bg-surface-alt p-3 font-mono text-[12px]">
            {JSON.stringify(client.attribute_mappings, null, 2)}
          </pre>
        </Field>
      )}
    </div>
  );
}
