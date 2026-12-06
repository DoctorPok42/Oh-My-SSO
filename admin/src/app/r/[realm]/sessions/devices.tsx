import { ErrorState } from "@/components/console/error-state";
import { Pagination } from "@/components/console/pagination";
import { ColumnHeads } from "@/components/console/skeletons";
import { Table, TableBody, TableCell, TableContainer, TableEmpty, TableHeader, TableRow } from "@/components/ui/table";
import { apiPath, getMe, loadCached } from "@/lib/api";
import { formatDateTime, formatRelative } from "@/lib/format";
import { COLUMNS } from "@/lib/pages";
import { canWrite } from "@/lib/permissions";
import type { DeviceAuthorizationRow, List } from "@/lib/types";
import { getI18n } from "@/i18n/server";
import { CancelDeviceButton } from "./cancel-device-button";

const LIMIT = 25;

/** The devices (TV, command line) whose sign-in waits for its user to type the code. */
export async function DeviceAuthorizationsTable({ realm, offset }: Readonly<{ realm: string; offset: number }>) {
  const base = `/r/${encodeURIComponent(realm)}/sessions`;
  const [me, list] = await Promise.all([
    getMe(),
    loadCached<List<DeviceAuthorizationRow>>(
      apiPath(["realms", realm, "device-authorizations"], { offset, limit: LIMIT }),
    ),
  ]);
  if (!list.ok) return <ErrorState error={list} />;
  const cancellable = me.ok && canWrite(me.data, "session");
  const tr = await getI18n();
  const { t, locale } = tr;
  const items = list.data.items;
  return (
    <TableContainer>
      <Table>
        <TableHeader>
          <TableRow>
            <ColumnHeads columns={COLUMNS.device_authorizations} />
          </TableRow>
        </TableHeader>
        <TableBody>
          {items.length === 0 && (
            <TableEmpty colSpan={7}>{t("sessions.empty_devices", "No device is waiting for its user.")}</TableEmpty>
          )}
          {items.map((d) => (
            <TableRow key={d.id}>
              <TableCell className="font-medium">{d.client.name || d.client.id}</TableCell>
              <TableCell className="font-mono text-[12px] text-text-secondary">{d.scopes.join(" ")}</TableCell>
              <TableCell className="font-mono text-[12px] text-text-secondary">{d.ip_address || "—"}</TableCell>
              <TableCell className="text-text-secondary" title={d.user_agent}>
                {d.device || t("sessions.unknown_device", "Unknown")}
              </TableCell>
              <TableCell className="whitespace-nowrap text-text-secondary" title={formatDateTime(d.created_at, locale)}>
                {formatRelative(d.created_at, undefined, tr)}
              </TableCell>
              <TableCell className="whitespace-nowrap text-text-secondary" title={formatDateTime(d.expires_at, locale)}>
                {formatRelative(d.expires_at, undefined, tr)}
              </TableCell>
              <TableCell className="text-right">
                {cancellable && <CancelDeviceButton realm={realm} id={d.id} client={d.client.name || d.client.id} />}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <Pagination
        basePath={base}
        params={{ type: "device" }}
        offset={offset}
        limit={LIMIT}
        count={items.length}
        total={list.data.total}
      />
    </TableContainer>
  );
}
