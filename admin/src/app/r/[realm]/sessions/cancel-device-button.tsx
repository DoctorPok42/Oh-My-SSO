"use client";

import { ConfirmAction } from "@/components/console/confirm";
import { useT } from "@/i18n/client";
import { cancelDeviceAuthorization } from "./actions";

export function CancelDeviceButton({ realm, id, client }: Readonly<{ realm: string; id: string; client: string }>) {
  const { t } = useT();
  return (
    <ConfirmAction
      trigger={t("sessions.device_cancel", "Cancel")}
      title={t("sessions.device_cancel_title", "Cancel this sign-in of {client}?", { client })}
      description={t(
        "sessions.device_cancel_text",
        "The device is told the sign-in was denied, and its code stops working. Use it when nobody should be signing in there.",
      )}
      confirmLabel={t("sessions.device_cancel_confirm", "Cancel the sign-in")}
      success={t("sessions.device_cancelled", "Device sign-in cancelled")}
      action={() => cancelDeviceAuthorization(realm, id)}
    />
  );
}
