import { cache, Suspense } from "react";
import { ErrorState } from "@/components/console/error-state";
import { PageHeader } from "@/components/console/page-header";
import { ColumnHeads } from "@/components/console/skeletons";
import { StatusBadge } from "@/components/console/status-badge";
import { OpenRow } from "@/components/console/drawer";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableContainer, TableEmpty, TableHeader, TableRow } from "@/components/ui/table";
import { apiPath, getMe, loadCached } from "@/lib/api";
import { actionLabel, categoryLabel } from "@/lib/labels";
import { COLUMNS, PAGES } from "@/lib/pages";
import { offsetParam } from "@/lib/pagination";
import { canWrite } from "@/lib/permissions";
import type { AuditAction, List, Webhook, WebhookDelivery } from "@/lib/types";
import { NewWebhookButton, WebhookDrawer, WebhookRowActions, type EventGroup } from "./webhook-drawer";
import { getI18n } from "@/i18n/server";

export async function generateMetadata() {
  const { tm } = await getI18n();
  return { title: tm(PAGES.webhooks.title) };
}

/** Lines of the delivery log per page of the drawer. */
const DELIVERIES = 20;

// The table and the drawer both need the list (React's cache(): one call per
// request).
const loadWebhooks = cache((realm: string) => loadCached<List<Webhook>>(apiPath(["realms", realm, "webhooks"])));
const loadCatalog = cache((realm: string) =>
  loadCached<{ items: AuditAction[] }>(apiPath(["realms", realm, "audit-logs", "actions"])),
);

export default async function WebhooksPage({
  params,
  searchParams,
}: Readonly<{
  params: Promise<{ realm: string }>;
  searchParams: Promise<{ new?: string; edit?: string; offset?: string }>;
}>) {
  const { realm } = await params;
  const sp = await searchParams;
  const me = await getMe();
  // Changing a webhook takes realm:write (and audit_log:read, to see this page).
  const writable = me.ok && canWrite(me.data, "realm");

  return (
    <>
      <PageHeader {...PAGES.webhooks} actions={writable && <NewWebhookButton />} />
      <WebhooksTable realm={realm} writable={writable} />
      <Suspense fallback={null}>
        <DrawerSlot realm={realm} sp={sp} writable={writable} />
      </Suspense>
    </>
  );
}

async function WebhooksTable({ realm, writable }: Readonly<{ realm: string; writable: boolean }>) {
  const [list, actions] = await Promise.all([loadWebhooks(realm), loadCatalog(realm)]);
  if (!list.ok) return <ErrorState error={list} />;
  const items = list.data.items;
  const catalog = new Map(actions.ok ? actions.data.items.map((a) => [a.name, a.label]) : []);
  const tr = await getI18n();
  const { t } = tr;
  return (
    <TableContainer>
      <Table>
        <TableHeader>
          <TableRow>
            <ColumnHeads columns={COLUMNS.webhooks} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.length === 0 && (
            <TableEmpty colSpan={4}>
              {t(
                "webhooks.empty",
                "No webhook yet. Add one to send audit entries (failed sign-ins, locked accounts…) to your SIEM or chat.",
              )}
            </TableEmpty>
          )}
          {items.map((w) => (
            <OpenRow id={w.id} key={w.id}>
              <TableCell className="max-w-[360px] truncate font-mono text-[13px]">{w.url}</TableCell>
              <TableCell>
                {w.events.length === 0 ? (
                  <span className="text-[13px] text-text-muted">{t("webhooks.all_events", "All actions")}</span>
                ) : (
                  <div className="flex flex-wrap gap-1">
                    {w.events.slice(0, 3).map((e) => (
                      <Badge key={e} tone="neutral">
                        {actionLabel(e, catalog, tr)}
                      </Badge>
                    ))}
                    {w.events.length > 3 && <Badge tone="neutral">+{w.events.length - 3}</Badge>}
                  </div>
                )}
              </TableCell>
              <TableCell>
                <StatusBadge status={w.enabled ? "active" : "disabled"} />
              </TableCell>
              <TableCell className="text-right">
                <WebhookRowActions realm={realm} webhook={w} writable={writable} />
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
}: Readonly<{
  realm: string;
  sp: { new?: string; edit?: string; offset?: string };
  writable: boolean;
}>) {
  const open = Boolean(sp.new || sp.edit);
  const offset = offsetParam(sp.offset);
  const [list, catalog, deliveries] = await Promise.all([
    sp.edit ? loadWebhooks(realm) : null,
    open ? loadCatalog(realm) : null,
    sp.edit
      ? loadCached<List<WebhookDelivery>>(
          apiPath(["realms", realm, "webhooks", sp.edit, "deliveries"], { offset, limit: DELIVERIES }),
        )
      : null,
  ]);
  const editing = sp.edit && list?.ok ? list.data.items.find((w) => w.id === sp.edit) : undefined;
  // The catalogue by category, in its order, in the console's language.
  const tr = await getI18n();
  const groups: EventGroup[] = [];
  for (const a of catalog?.ok ? catalog.data.items : []) {
    const label = categoryLabel(a.category, tr);
    let g = groups.find((x) => x.label === label);
    if (!g) {
      g = { label, options: [] };
      groups.push(g);
    }
    g.options.push({ id: a.name, name: actionLabel(a.name, new Map([[a.name, a.label]]), tr), hint: a.name });
  }
  let mode: "create" | "edit" | null = null;
  if (sp.new) mode = "create";
  else if (editing) mode = "edit";
  return (
    <WebhookDrawer
      realm={realm}
      mode={mode}
      webhook={editing ?? null}
      groups={groups}
      deliveries={deliveries?.ok ? deliveries.data : null}
      offset={offset}
      writable={writable}
    />
  );
}
