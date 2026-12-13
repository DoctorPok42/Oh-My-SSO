"use client";

import { Plus } from "lucide-react";
import { useState } from "react";
import { ConfirmAction } from "@/components/console/confirm";
import { Drawer, useDrawerUrl, useEditLock } from "@/components/console/drawer";
import { useStepUp } from "@/components/console/step-up";
import { useAction } from "@/components/console/use-action";
import { Banner } from "@/components/ui/banner";
import { Button } from "@/components/ui/button";
import { CheckboxField } from "@/components/ui/checkbox";
import { ChipSelect } from "@/components/ui/chip-select";
import { CopyButton } from "@/components/ui/copy-button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Segmented } from "@/components/ui/segmented";
import { useT } from "@/i18n/client";
import type { IdentityProvider, ProviderKind } from "@/lib/types";
import { sameContent } from "@/lib/utils";
import {
  createIdentityProvider,
  deleteIdentityProvider,
  updateIdentityProvider,
  type IdentityProviderBody,
} from "./actions";

type Option = { id: string; name: string };

/** The attributes a claim can be redirected for, with the claim read by default. */
const MAPPED = [
  ["username", "preferred_username"],
  ["email", "email"],
  ["given_name", "given_name"],
  ["family_name", "family_name"],
] as const;

const KINDS: { value: ProviderKind; label: string }[] = [
  { value: "oidc", label: "OpenID Connect" },
  { value: "github", label: "GitHub" },
  { value: "entra", label: "Entra ID (multi-tenant)" },
];

const defaultScopes = (kind: ProviderKind) => (kind === "github" ? "read:user user:email" : "profile email");

/** The fields that show their own error; any other one goes to the banner. */
const SHOWN = new Set([
  "alias",
  "name",
  "issuer_url",
  "client_id",
  "client_secret",
  "scopes",
  "allowed_domains",
  "allowed_tenants",
  "claim_mapping",
]);

type Draft = {
  alias: string;
  kind: ProviderKind;
  name: string;
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  client_secret: string;
  scopes: string;
  mapping: Record<string, string>;
  auto_provisioning: boolean;
  default_roles: string[];
  default_groups: string[];
  trust_email: boolean;
  link_by_email: boolean;
  allowed_domains: string;
  allowed_tenants: string;
  redirect_by_default: boolean;
  remove_links: boolean;
};

const list = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

function toDraft(p: IdentityProvider | null): Draft {
  return {
    alias: p?.alias ?? "",
    kind: p?.kind ?? "oidc",
    name: p?.name ?? "",
    enabled: p?.enabled ?? true,
    issuer_url: p?.issuer_url ?? "",
    client_id: p?.client_id ?? "",
    client_secret: "",
    scopes: (p?.scopes ?? ["profile", "email"]).join(" "),
    mapping: p?.claim_mapping ?? {},
    auto_provisioning: p?.auto_provisioning ?? false,
    default_roles: p?.default_roles ?? [],
    default_groups: p?.default_groups ?? [],
    trust_email: p?.trust_email ?? false,
    link_by_email: p?.link_by_email ?? false,
    allowed_domains: (p?.allowed_domains ?? []).join(" "),
    allowed_tenants: (p?.allowed_tenants ?? []).join(" "),
    redirect_by_default: p?.redirect_by_default ?? false,
    remove_links: false,
  };
}

export function NewIdentityProviderButton() {
  const { openNew } = useDrawerUrl();
  const stepUp = useStepUp();
  const { t } = useT();
  return (
    <Button onClick={() => stepUp.ensure(openNew, "new=1")}>
      <Plus />
      {t("identity_providers.new", "New provider")}
    </Button>
  );
}

export function IdentityProviderRowActions({
  realm,
  provider,
  writable,
}: Readonly<{ realm: string; provider: IdentityProvider; writable: boolean }>) {
  const { openEdit } = useDrawerUrl();
  const { t } = useT();
  return (
    <div className="flex justify-end gap-2">
      <Button variant="secondary" size="xs" onClick={() => openEdit(provider.id)}>
        {writable ? t("common.edit", "Edit") : t("common.view", "View")}
      </Button>
      {writable && (
        <ConfirmAction
          trigger={t("common.delete", "Delete")}
          title={t("identity_providers.delete.title", "Delete the provider {name}?", { name: provider.name })}
          description={t(
            "identity_providers.delete.text",
            "Its sign-in button disappears and the links between its accounts and the users are removed. The users keep their accounts, but can only sign in another way they have.",
          )}
          confirmLabel={t("identity_providers.delete.confirm", "Delete provider")}
          success={t("identity_providers.delete.done", "Provider deleted")}
          action={() => deleteIdentityProvider(realm, provider.id)}
        />
      )}
    </div>
  );
}

export function IdentityProviderDrawer({
  realm,
  mode,
  provider,
  roles,
  groups,
  writable,
}: Readonly<{
  realm: string;
  mode: "create" | "edit" | null;
  provider: IdentityProvider | null;
  roles: Option[];
  groups: Option[];
  writable: boolean;
}>) {
  const { closeDropping, openEdit } = useDrawerUrl();
  const close = () => closeDropping([]);
  const { run, pending } = useAction();
  const { t } = useT();
  const [draft, setDraft] = useState<Draft>(() => toDraft(provider));
  // What is saved: the answer of the last save is here before the page's data.
  const [saved, setSaved] = useState<Draft>(draft);
  const [error, setError] = useState<{ field?: string; message: string } | null>(null);
  const key = mode === "create" ? "new" : (provider?.id ?? "");
  const [lastKey, setLastKey] = useState(key);
  const reset = (p: IdentityProvider | null) => {
    setSaved(toDraft(p));
    setDraft(toDraft(p));
  };
  if (key !== lastKey) {
    setLastKey(key);
    reset(provider);
    setError(null);
  }
  let intent: string | undefined;
  if (mode === "create") intent = "new=1";
  else if (provider) intent = `edit=${provider.id}`;
  const { locked, banner } = useEditLock({ canWrite: writable, intent });
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => ({ ...d, [k]: v }));
  const newClientId = mode === "edit" && draft.client_id.trim() !== saved.client_id;
  const dirty = !sameContent(draft, saved);
  const err = (field: string) => (error?.field === field ? error.message : undefined);
  const entra = draft.kind === "entra";

  let submitLabel = t("common.save", "Save");
  if (pending) submitLabel = t("common.saving", "Saving…");
  else if (mode === "create") submitLabel = t("identity_providers.create", "Create provider");

  async function save() {
    setError(null);
    const body: IdentityProviderBody = {
      name: draft.name.trim(),
      enabled: draft.enabled,
      // GitHub and Entra ID: set by the server.
      issuer_url: draft.kind === "oidc" ? draft.issuer_url.trim() : undefined,
      client_id: draft.client_id.trim(),
      scopes: list(draft.scopes),
      claim_mapping: Object.fromEntries(Object.entries(draft.mapping).filter(([, v]) => v.trim() !== "")),
      auto_provisioning: draft.auto_provisioning,
      default_roles: draft.default_roles,
      default_groups: draft.default_groups,
      trust_email: !entra && draft.trust_email,
      link_by_email: draft.link_by_email,
      allowed_domains: list(draft.allowed_domains),
      allowed_tenants: entra ? list(draft.allowed_tenants) : undefined,
      redirect_by_default: draft.redirect_by_default,
    };
    // Absent: the secret stays as it is.
    if (draft.client_secret !== "") body.client_secret = draft.client_secret;
    if (newClientId && draft.remove_links) body.remove_links = true;
    if (mode === "create") {
      body.alias = draft.alias.trim();
      body.kind = draft.kind;
      const r = await run(() => createIdentityProvider(realm, body), {
        quiet: true,
        intent,
        success: t("identity_providers.created", "Provider created"),
      });
      if (!r.ok) return setError({ field: r.field, message: r.message });
      openEdit(r.data.id);
      return;
    }
    const r = await run(() => updateIdentityProvider(realm, provider!.id, body), {
      quiet: true,
      success: t("identity_providers.saved", "Provider saved"),
    });
    if (!r.ok) return setError({ field: r.field, message: r.message });
    reset(r.data); // as the server keeps it, and without the secret
  }

  return (
    <Drawer
      open={mode !== null}
      onClose={close}
      dirty={dirty}
      title={mode === "create" ? t("identity_providers.new", "New provider") : (provider?.name ?? "")}
      description={t(
        "identity_providers.description",
        "Users sign in at the provider, then come back here: an account is found by its link, by its verified e-mail address, or created.",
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
      {error && !(error.field && SHOWN.has(error.field)) && <Banner tone="danger">{error.message}</Banner>}
      {mode === "edit" && provider && (
        <Field
          label={t("identity_providers.field.redirect_uri", "Redirect URI")}
          hint={t(
            "identity_providers.field.redirect_uri_hint",
            "Register this address at the provider, as the sign-in redirect.",
          )}
        >
          <div className="flex items-center gap-3">
            <code className="flex-1 break-all rounded-sm border border-border bg-surface-alt px-3 py-2 font-mono text-[13px]">
              {provider.redirect_uri}
            </code>
            <CopyButton value={provider.redirect_uri} />
          </div>
        </Field>
      )}
      <fieldset disabled={locked} className="space-y-5">
        {mode === "create" ? (
          <Field label={t("identity_providers.field.kind", "Provider")}>
            <Segmented
              label={t("identity_providers.field.kind", "Provider")}
              value={draft.kind}
              disabled={locked}
              onChange={(k) => setDraft((d) => ({ ...d, kind: k, scopes: defaultScopes(k), trust_email: false }))}
              options={KINDS}
            />
          </Field>
        ) : (
          // Fixed at creation: plain text, not a control that looks broken.
          <Field
            label={t("identity_providers.field.kind", "Provider")}
            hint={t("identity_providers.field.kind_fixed", "Set at creation.")}
          >
            <p className="text-[14px] font-medium">{KINDS.find((k) => k.value === draft.kind)?.label}</p>
          </Field>
        )}
        {mode === "create" && (
          <Field
            label={t("identity_providers.field.alias", "Alias")}
            htmlFor="p-alias"
            hint={t(
              "identity_providers.field.alias_hint",
              "Lower-case letters, digits and dashes. It is in the sign-in address and never changes.",
            )}
            error={err("alias")}
          >
            <Input
              id="p-alias"
              autoFocus
              className="font-mono"
              value={draft.alias}
              onChange={(e) => set("alias", e.target.value)}
              placeholder="entra"
            />
          </Field>
        )}
        <Field
          label={t("identity_providers.field.name", "Name")}
          htmlFor="p-name"
          hint={t("identity_providers.field.name_hint", "Shown on the button: “Sign in with …”.")}
          error={err("name")}
        >
          <Input id="p-name" value={draft.name} onChange={(e) => set("name", e.target.value)} placeholder="Microsoft" />
        </Field>
        <CheckboxField
          id="p-enabled"
          label={t("identity_providers.field.enabled", "Enabled")}
          checked={draft.enabled}
          onCheckedChange={(v) =>
            setDraft((d) => ({ ...d, enabled: v === true, redirect_by_default: v === true && d.redirect_by_default }))
          }
        />
        {draft.kind === "oidc" && (
          <Field
            label={t("identity_providers.field.issuer", "Issuer URL")}
            htmlFor="p-issuer"
            hint={
              mode === "edit"
                ? t(
                    "identity_providers.field.issuer_fixed",
                    "It cannot change: the linked accounts depend on it. For another issuer, create another provider.",
                  )
                : t(
                    "identity_providers.field.issuer_hint",
                    "Where /.well-known/openid-configuration is found. Entra ID: https://login.microsoftonline.com/<tenant id>/v2.0. Google: https://accounts.google.com.",
                  )
            }
            error={err("issuer_url")}
          >
            <Input
              id="p-issuer"
              className="font-mono"
              value={draft.issuer_url}
              readOnly={mode === "edit"}
              onChange={(e) => set("issuer_url", e.target.value)}
            />
          </Field>
        )}
        {entra && (
          <Field
            label={t("identity_providers.field.tenants", "Accepted tenants")}
            htmlFor="p-tenants"
            hint={t(
              "identity_providers.field.tenants_hint",
              "Entra ID tenant IDs, separated by spaces. Empty: any tenant, personal Microsoft accounts included.",
            )}
            error={err("allowed_tenants")}
          >
            <Input
              id="p-tenants"
              className="font-mono"
              value={draft.allowed_tenants}
              onChange={(e) => set("allowed_tenants", e.target.value)}
              placeholder="00000000-0000-0000-0000-000000000000"
            />
          </Field>
        )}
        <Field label={t("identity_providers.field.client_id", "Client ID")} htmlFor="p-cid" error={err("client_id")}>
          <Input
            id="p-cid"
            className="font-mono"
            value={draft.client_id}
            onChange={(e) => set("client_id", e.target.value)}
          />
        </Field>
        {newClientId && (
          <CheckboxField
            id="p-unlink"
            label={t("identity_providers.field.remove_links", "Unlink every user")}
            hint={t(
              "identity_providers.field.remove_links_hint",
              "Entra ID names its users per application: with another client ID, nobody is recognized. Unlinked, they are linked again by e-mail address at their next sign-in, if that is on. Not needed for Google.",
            )}
            checked={draft.remove_links}
            onCheckedChange={(v) => set("remove_links", v === true)}
          />
        )}
        <Field
          label={t("identity_providers.field.client_secret", "Client secret")}
          htmlFor="p-secret"
          hint={
            provider?.has_secret
              ? t("identity_providers.field.secret_set", "A secret is stored. Type one only to replace it.")
              : t("identity_providers.field.secret_none", "Stored encrypted; it is never shown again.")
          }
          error={err("client_secret")}
        >
          <Input
            id="p-secret"
            type="password"
            autoComplete="off"
            value={draft.client_secret}
            onChange={(e) => set("client_secret", e.target.value)}
          />
        </Field>
        <Field
          label={t("identity_providers.field.scopes", "Scopes")}
          htmlFor="p-scopes"
          hint={
            draft.kind === "github"
              ? t(
                  "identity_providers.field.scopes_hint_github",
                  "Separated by spaces. user:email gives the verified address.",
                )
              : t("identity_providers.field.scopes_hint", "Besides openid, separated by spaces.")
          }
          error={err("scopes")}
        >
          <Input
            id="p-scopes"
            className="font-mono"
            value={draft.scopes}
            onChange={(e) => set("scopes", e.target.value)}
          />
        </Field>

        <h3 className="pt-2 text-[13px] font-semibold text-text-secondary">
          {t("identity_providers.section.accounts", "Accounts")}
        </h3>
        {entra ? (
          <p className="text-[13px] text-text-muted">
            {t(
              "identity_providers.entra_email",
              "Entra ID does not verify e-mail addresses: an address counts as verified only with the optional claim xms_edov, to add in the application's token configuration.",
            )}
          </p>
        ) : (
          <CheckboxField
            id="p-trust"
            label={t("identity_providers.field.trust_email", "Trust its e-mail addresses")}
            hint={t(
              "identity_providers.field.trust_email_hint",
              "Only for a provider that checks them (a single Entra ID tenant, a Google Workspace). Otherwise, only an address it says is verified counts.",
            )}
            checked={draft.trust_email}
            onCheckedChange={(v) => set("trust_email", v === true)}
          />
        )}
        <CheckboxField
          id="p-link"
          label={t("identity_providers.field.link_by_email", "Link to the account with the same e-mail address")}
          hint={t(
            "identity_providers.field.link_by_email_hint",
            "A first sign-in joins the existing account instead of being refused. Needs a verified address.",
          )}
          checked={draft.link_by_email}
          onCheckedChange={(v) => set("link_by_email", v === true)}
        />
        <CheckboxField
          id="p-auto"
          label={t("identity_providers.field.auto_provisioning", "Create the account at first sign-in")}
          hint={t("identity_providers.field.auto_provisioning_hint", "Needs a verified address, as linking does.")}
          checked={draft.auto_provisioning}
          onCheckedChange={(v) => set("auto_provisioning", v === true)}
        />
        {draft.auto_provisioning && (
          <>
            <Field label={t("identity_providers.field.default_roles", "Roles of a created account")}>
              <ChipSelect
                label="roles"
                options={roles}
                value={draft.default_roles}
                onChange={(v) => set("default_roles", v)}
                disabled={locked}
              />
            </Field>
            <Field label={t("identity_providers.field.default_groups", "Groups of a created account")}>
              <ChipSelect
                label="groups"
                options={groups}
                value={draft.default_groups}
                onChange={(v) => set("default_groups", v)}
                disabled={locked}
              />
            </Field>
          </>
        )}
        <Field
          label={t("identity_providers.field.domains", "Accepted e-mail domains")}
          htmlFor="p-domains"
          hint={t("identity_providers.field.domains_hint", "Separated by spaces. Empty: any domain.")}
          error={err("allowed_domains")}
        >
          <Input
            id="p-domains"
            className="font-mono"
            value={draft.allowed_domains}
            onChange={(e) => set("allowed_domains", e.target.value)}
            placeholder="corp.example"
          />
        </Field>
        <CheckboxField
          id="p-default"
          label={t("identity_providers.field.redirect_by_default", "Send users straight to this provider")}
          hint={t(
            "identity_providers.field.redirect_by_default_hint",
            "The sign-in page skips the password form. If the provider is down, the form is at /r/<realm>/account?local=1. One per realm.",
          )}
          checked={draft.redirect_by_default}
          disabled={!draft.enabled}
          onCheckedChange={(v) => set("redirect_by_default", v === true)}
        />

        <h3 className="pt-2 text-[13px] font-semibold text-text-secondary">
          {t("identity_providers.section.claims", "Claims")}
        </h3>
        <p className="text-[13px] text-text-muted">
          {t(
            "identity_providers.claims_hint",
            "Which claim of the ID token holds each attribute. Empty: the standard one.",
          )}
        </p>
        {MAPPED.map(([attr, std]) => (
          <Field key={attr} label={attr} htmlFor={`p-map-${attr}`} error={err("claim_mapping")}>
            <Input
              id={`p-map-${attr}`}
              className="font-mono"
              placeholder={std}
              value={draft.mapping[attr] ?? ""}
              onChange={(e) => set("mapping", { ...draft.mapping, [attr]: e.target.value })}
            />
          </Field>
        ))}
      </fieldset>
    </Drawer>
  );
}
