// OIDC Front-Channel Logout 1.0: each application's frontchannel_logout_uri
// is loaded in a hidden iframe; once they all loaded (or after a few
// seconds: a slow one must not hold the user), the browser goes on.
(() => {
  "use strict";
  const box = document.getElementById("frontchannel");
  if (!box) return;
  const next = box.dataset.href;
  const frames = Array.from(box.querySelectorAll("iframe.fc"));
  let left = frames.length;
  let gone = false;
  const go = () => {
    if (gone) return;
    gone = true;
    window.location.replace(next);
  };
  for (const f of frames) {
    // The listener first, then the source: no load event is missed.
    f.addEventListener("load", () => {
      left -= 1;
      if (left <= 0) go();
    });
    f.src = f.dataset.src;
  }
  if (left === 0) go();
  window.setTimeout(go, 4000);
})();
