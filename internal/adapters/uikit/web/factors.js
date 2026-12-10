// Second factors: what the sign-in page and the account console share.
(() => {
  "use strict";
  // The server speaks base64url JSON, the browser's WebAuthn API wants
  // ArrayBuffers.
  const dec = (s) => Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((s.length + 3) % 4)), (c) => c.codePointAt(0));
  // The padding only ever ends the string: nothing to match with a pattern.
  const enc = (buf) => btoa(String.fromCodePoint(...new Uint8Array(buf))).replaceAll("+", "-").replaceAll("/", "_").split("=")[0];
  const ids = (list) => (list || []).map((c) => ({ ...c, id: dec(c.id) }));

  window.omssoWebAuthn = {
    requestOptions: ({ publicKey: pk }) => ({ ...pk, challenge: dec(pk.challenge), allowCredentials: ids(pk.allowCredentials) }),
    creationOptions: ({ publicKey: pk }) => ({
      ...pk, challenge: dec(pk.challenge), user: { ...pk.user, id: dec(pk.user.id) }, excludeCredentials: ids(pk.excludeCredentials),
    }),
    credentialJSON(cred) {
      if (cred.toJSON) return cred.toJSON();
      const r = cred.response;
      return {
        id: cred.id, rawId: enc(cred.rawId), type: cred.type,
        authenticatorAttachment: cred.authenticatorAttachment,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: r.attestationObject
          ? { clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] }
          : { clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData), signature: enc(r.signature),
            userHandle: r.userHandle ? enc(r.userHandle) : null },
      };
    },
  };

  // Backup codes (#codes): shown by the server, or by the script that got
  // them; then copied or downloaded.
  window.omssoShowCodes = (codes) => document.getElementById("codes").replaceChildren(...codes.map((c) => {
    const li = document.createElement("li");
    li.textContent = c;
    return li;
  }));
  const texts = document.currentScript.dataset; // translated with the script tag
  document.addEventListener("click", async (ev) => {
    const copy = ev.target.closest("[data-copy-codes]");
    const download = ev.target.closest("[data-download-codes]");
    if (!copy && !download) return;
    const text = [...document.querySelectorAll("#codes li")].map((li) => li.textContent.trim()).join("\n") + "\n";
    if (copy) {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = texts.copied;
      } catch {
        copy.textContent = texts.copyFailed;
      }
      return;
    }
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "backup-codes.txt";
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
})();
