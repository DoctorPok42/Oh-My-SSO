import { Suspense } from "react";
import { BulkCell, BulkHead } from "@/components/console/bulk";
import { ErrorState } from "@/components/console/error-state";
import { PageHeader } from "@/components/console/page-header";
import { Pagination } from "@/components/console/pagination";
import { offsetParam } from "@/lib/pagination";
import { ColumnHeads } from "@/components/console/skeletons";
import { ManagedBadge, ProtocolBadge, StatusBadge } from "@/components/console/status-badge";
import { SegmentedLinks } from "@/components/ui/segmented";
import { OpenRow } from "@/components/console/drawer";
import {
  MOBILE_HIDDEN,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableEmpty,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { getI18n } from "@/i18n/server";
import { apiPath, getMe, load, loadCached } from "@/lib/api";
import { BULK_ROW } from "@/lib/bulk";
import { formatDate } from "@/lib/format";
import { MFA_METHODS } from "@/lib/labels";
import type { ApiResult } from "@/lib/api-error";
import { COLUMNS, PAGES } from "@/lib/pages";
import { can, canWrite, type Resource } from "@/lib/permissions";
import type { Access, Client, ClientScope, ClientSummary, List, Me } from "@/lib/types";
import { cn } from "@/lib/utils";
import { ClientsBulk } from "./bulk";
import { ClientDrawer, ClientRowActions, NewClientButton } from "./client-drawer";

export async function generateMetadata() {
  const { tm } = await getI18n();
  return { title: tm(PAGES.clients.title) };
}

const LIMIT = 20;

type Search = { protocol?: string; offset?: string; new?: string; edit?: string };

// The table arrives with the page (no skeleton around it, see
// navigation-progress.tsx). The drawer loads apart: the item and the lists it
// offers, all in parallel.
export default async function ClientsPage({
  params,
  searchParams,
}: Readonly<{
  params: Promise<{ realm: string }>;
  searchParams: Promise<Search>;
}>) {
  const { realm } = await params;
  const sp = await searchParams;
  const protocol = sp.protocol === "oidc" || sp.protocol === "saml2" ? sp.protocol : undefined;
  const offset = offsetParam(sp.offset);
  const base = `/r/${encodeURIComponent(realm)}/clients`;
  const me = await getMe();
  const writable = me.ok && canWrite(me.data, "client");
  const { t } = await getI18n();

  return (
    <>
      <PageHeader {...PAGES.clients} actions={writable && <NewClientButton />} />
      <Suspense fallback={null}>
        <ClientDrawerSlot realm={realm} sp={sp} me={me} writable={writable} />
      </Suspense>
      <div className="mb-4">
        <SegmentedLinks
          label={t("clients.filter.protocol", "Protocol")}
          items={[
            { href: base, label: t("common.all", "All"), active: !protocol },
            { href: `${base}?protocol=oidc`, label: "OIDC", active: protocol === "oidc" },
            { href: `${base}?protocol=saml2`, label: "SAML 2.0", active: protocol === "saml2" },
          ]}
        />
      </div>
      <ClientsTable realm={realm} base={base} protocol={protocol} offset={offset} writable={writable} />
    </>
  );
}

async function ClientsTable({
  realm,
  base,
  protocol,
  offset,
  writable,
}: {
  realm: string;
  base: string;
  protocol: string | undefined;
  offset: number;
  writable: boolean;
}) {
  const list = await loadCached<List<ClientSummary>>(
    apiPath(["realms", realm, "clients"], { protocol, offset, limit: LIMIT }),
  );
  if (!list.ok) return <ErrorState error={list} />;
  const items = list.data.items;
  const { t, locale } = await getI18n();
  const table = (
    <TableContainer>
      <Table>
        <TableHeader>
          <TableRow>
            <BulkHead />
            <ColumnHeads columns={COLUMNS.clients} mobileHidden={[2, 4]} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.length === 0 && (
            <TableEmpty colSpan={7}>
              {protocol
                ? t("clients.empty_protocol", "No client with this protocol.")
                : t("clients.empty", "No client yet: create one to connect an application.")}
            </TableEmpty>
          )}
          {items.map((c) => (
            <OpenRow id={c.id} key={c.id} className={BULK_ROW}>
              <BulkCell
                id={c.id}
                label={c.name}
                blocked={
                  c.managed_by === "config"
                    ? t("clients.managed_bulk", "Managed by the configuration: not part of bulk actions")
                    : undefined
                }
              />
              <TableCell>
                <div className="flex items-center gap-2 font-medium">
                  {c.name}
                  <ManagedBadge managedBy={c.managed_by} />
                </div>
              </TableCell>
              <TableCell>
                <ProtocolBadge protocol={c.protocol} />
              </TableCell>
              <TableCell
                className={cn(MOBILE_HIDDEN, "max-w-[320px] truncate font-mono text-[12px] text-text-secondary")}
              >
                {c.client_id || c.entity_id}
              </TableCell>
              <TableCell>
                <StatusBadge status={c.status} />
              </TableCell>
              <TableCell className={cn(MOBILE_HIDDEN, "whitespace-nowrap text-text-secondary")}>
                {formatDate(c.created_at, locale)}
              </TableCell>
              <TableCell className="text-right">
                <ClientRowActions realm={realm} client={c} writable={writable} />
              </TableCell>
            </OpenRow>
          ))}
        </TableBody>
      </Table>
      <Pagination
        basePath={base}
        params={{ protocol }}
        offset={offset}
        limit={LIMIT}
        count={items.length}
        total={list.data.total}
      />
    </TableContainer>
  );
  return (
    <ClientsBulk
      realm={realm}
      protocol={protocol}
      page={items.filter((c) => c.managed_by !== "config").map((c) => c.id)}
      total={list.data.total}
      writable={writable}
    >
      {table}
    </ClientsBulk>
  );
}

/**
 * The drawer (always mounted: it opens at the click, see components/console/drawer.tsx).
 * The item and the drawer's choices load together, and only what this admin
 * may read (a refused call is an "authorization denied" audit entry).
 */
async function ClientDrawerSlot({
  realm,
  sp,
  me,
  writable,
}: {
  realm: string;
  sp: Search;
  me: ApiResult<Me>;
  writable: boolean;
}) {
  const open = !!sp.new || !!sp.edit;
  const may = (r: Resource) => open && me.ok && can(me.data, r);
  const [detail, roles, groups, scopes] = await Promise.all([
    sp.edit ? load<Client>(apiPath(["realms", realm, "clients", sp.edit])) : null,
    may("access") ? loadCached<List<Access>>(apiPath(["realms", realm, "roles"])) : null,
    may("access") ? loadCached<List<Access>>(apiPath(["realms", realm, "groups"])) : null,
    may("client_scope") ? loadCached<List<ClientScope>>(apiPath(["realms", realm, "client-scopes"])) : null,
  ]);
  return (
    <>
      {detail && !detail.ok && (
        <div className="mb-4">
          <ErrorState error={detail} />
        </div>
      )}
      <ClientDrawer
        realm={realm}
        mode={sp.new ? "create" : detail?.ok ? "edit" : null}
        client={detail?.ok ? detail.data : null}
        writable={writable}
        roles={roles?.ok ? roles.data.items : []}
        groups={groups?.ok ? groups.data.items : []}
        scopes={scopes?.ok ? scopes.data.items : []}
        mfaMethods={MFA_METHODS}
        canReadAccess={me.ok && can(me.data, "access")}
        canSuspend={me.ok && canWrite(me.data, "timeout")}
      />
    </>
  );
}
