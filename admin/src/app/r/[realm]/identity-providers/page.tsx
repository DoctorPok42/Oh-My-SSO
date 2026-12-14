import { cache, Suspense } from "react";
import { ErrorState } from "@/components/console/error-state";
import { PageHeader } from "@/components/console/page-header";
import { ColumnHeads } from "@/components/console/skeletons";
import { StatusBadge } from "@/components/console/status-badge";
import { OpenRow } from "@/components/console/drawer";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableContainer, TableEmpty, TableHeader, TableRow } from "@/components/ui/table";
import { apiPath, getMe, loadCached } from "@/lib/api";
import { COLUMNS, PAGES } from "@/lib/pages";
import { can, canWrite } from "@/lib/permissions";
import type { Access, IdentityProvider, List } from "@/lib/types";
import {
  IdentityProviderDrawer,
  IdentityProviderRowActions,
  NewIdentityProviderButton,
} from "./identity-provider-drawer";
import { getI18n } from "@/i18n/server";

export async function generateMetadata() {
  const { tm } = await getI18n();
  return { title: tm(PAGES.identityProviders.title) };
}

// The table and the drawer both need the list (React's cache(): one call per
// request).
const loadProviders = cache((realm: string) =>
  loadCached<List<IdentityProvider>>(apiPath(["realms", realm, "identity-providers"])),
);

export default async function IdentityProvidersPage({
  params,
  searchParams,
}: Readonly<{
  params: Promise<{ realm: string }>;
  searchParams: Promise<{ new?: string; edit?: string }>;
}>) {
  const { realm } = await params;
  const sp = await searchParams;
  const me = await getMe();
  // A provider creates accounts and gives them roles: user:write too.
  const writable = me.ok && canWrite(me.data, "realm") && canWrite(me.data, "user");

  return (
    <>
      <PageHeader {...PAGES.identityProviders} actions={writable && <NewIdentityProviderButton />} />
      <ProvidersTable realm={realm} writable={writable} />
      <Suspense fallback={null}>
        <DrawerSlot realm={realm} sp={sp} writable={writable} canPickAccess={me.ok && can(me.data, "access")} />
      </Suspense>
    </>
  );
}

async function ProvidersTable({ realm, writable }: Readonly<{ realm: string; writable: boolean }>) {
  const list = await loadProviders(realm);
  if (!list.ok) return <ErrorState error={list} />;
  const { t } = await getI18n();
  return (
    <TableContainer>
      <Table>
        <TableHeader>
          <TableRow>
            <ColumnHeads columns={COLUMNS.identityProviders} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {list.data.items.length === 0 && (
            <TableEmpty colSpan={5}>
              {t(
                "identity_providers.empty",
                "No identity provider yet. Add one so that users can sign in with their company account.",
              )}
            </TableEmpty>
          )}
          {list.data.items.map((p) => (
            <OpenRow id={p.id} key={p.id}>
              <TableCell className="font-medium">{p.name}</TableCell>
              <TableCell className="max-w-[320px] truncate font-mono text-[13px]">{p.issuer_url}</TableCell>
              <TableCell>
                <div className="flex flex-wrap gap-1">
                  {p.redirect_by_default && (
                    <Badge tone="info">{t("identity_providers.badge.default", "Default")}</Badge>
                  )}
                  {p.auto_provisioning && (
                    <Badge tone="neutral">{t("identity_providers.badge.creates", "Creates accounts")}</Badge>
                  )}
                  {p.link_by_email && (
                    <Badge tone="neutral">{t("identity_providers.badge.links", "Links by e-mail")}</Badge>
                  )}
                </div>
              </TableCell>
              <TableCell>
                <StatusBadge status={p.enabled ? "active" : "disabled"} />
              </TableCell>
              <TableCell className="text-right">
                <IdentityProviderRowActions realm={realm} provider={p} writable={writable} />
              </TableCell>
            </OpenRow>
          ))}
        </TableBody>
      </Table>
    </TableContainer>
  );
}

async function DrawerSlot({
  realm,
  sp,
  writable,
  canPickAccess,
}: Readonly<{ realm: string; sp: { new?: string; edit?: string }; writable: boolean; canPickAccess: boolean }>) {
  const open = Boolean(sp.new || sp.edit);
  const [list, roles, groups] = await Promise.all([
    sp.edit ? loadProviders(realm) : null,
    open && canPickAccess ? loadCached<List<Access>>(apiPath(["realms", realm, "roles"])) : null,
    open && canPickAccess ? loadCached<List<Access>>(apiPath(["realms", realm, "groups"])) : null,
  ]);
  const editing = sp.edit && list?.ok ? list.data.items.find((p) => p.id === sp.edit) : undefined;
  let mode: "create" | "edit" | null = null;
  if (sp.new) mode = "create";
  else if (editing) mode = "edit";
  const options = (l: typeof roles) => (l?.ok ? l.data.items.map((a) => ({ id: a.id, name: a.name })) : []);
  return (
    <IdentityProviderDrawer
      realm={realm}
      mode={mode}
      provider={editing ?? null}
      roles={options(roles)}
      groups={options(groups)}
      writable={writable}
    />
  );
}
