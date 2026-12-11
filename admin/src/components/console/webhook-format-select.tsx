"use client";

import { NativeSelect } from "@/components/ui/native-select";
import { useT } from "@/i18n/client";
import type { WebhookFormat } from "@/lib/types";
import { WEBHOOK_FORMATS } from "@/lib/webhook-format";

/** The format of a webhook: the audit log's (drawer) and the alerts' (settings). */
export function WebhookFormatSelect({
  id,
  value,
  onChange,
}: Readonly<{ id: string; value: WebhookFormat; onChange: (v: WebhookFormat) => void }>) {
  const { tm } = useT();
  return (
    <NativeSelect id={id} value={value} onChange={(e) => onChange(e.target.value as WebhookFormat)}>
      {Object.entries(WEBHOOK_FORMATS).map(([format, { label }]) => (
        <option key={format} value={format}>
          {tm(label)}
        </option>
      ))}
    </NativeSelect>
  );
}
