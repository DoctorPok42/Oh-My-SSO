// An eye at the end of every password field, to read what was typed. Its
// label comes translated with the script tag (data-label).
(() => {
  "use strict";
  const label = document.currentScript.dataset.label;
  const svg = (d) => `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  // lucide eye and eye-off, the icons of the admin console.
  const eye = svg('<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>');
  const eyeOff = svg('<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>');

  for (const input of document.querySelectorAll('input[type="password"]')) {
    const focused = document.activeElement === input;
    const box = document.createElement("div");
    box.className = "password-field";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-ghost password-toggle";
    btn.title = label;
    btn.setAttribute("aria-label", label);
    btn.setAttribute("aria-controls", input.id);
    const show = (on) => {
      input.type = on ? "text" : "password";
      btn.setAttribute("aria-pressed", String(on));
      btn.innerHTML = on ? eyeOff : eye;
    };
    show(false);
    btn.addEventListener("click", () => show(input.type === "password"));
    // Hidden again when sent: the browser must not keep it as plain text.
    input.form?.addEventListener("submit", () => show(false), true);
    input.before(box);
    box.append(input, btn);
    if (focused) input.focus(); // moving the field lost it
  }
})();
