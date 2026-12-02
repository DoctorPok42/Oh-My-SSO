(() => {
  "use strict";

  window.omssoOtpBoxes = function (input) {
    if (input.hidden) return;
    input.required = false;
    const box = document.createElement("div");
    box.className = "otp";
    const cells = Array.from({ length: 6 }, (_, i) => {
      const c = document.createElement("input");
      c.className = "input";
      c.inputMode = "numeric";
      c.autocomplete = i ? "off" : "one-time-code";
      c.setAttribute("aria-label", `${input.labels[0] ? input.labels[0].textContent : ""} ${i + 1}/6`.trim());
      if (input.getAttribute("aria-invalid")) c.setAttribute("aria-invalid", "true");
      return c;
    });
    const sync = () => {
      input.value = cells.map((c) => c.value).join("");
      if (input.value.length === 6) input.form.requestSubmit();
    };
    cells.forEach((c, i) => {
      c.addEventListener("input", () => {
        const digits = c.value.replace(/\D/g, "").split("");
        c.value = "";
        digits.slice(0, 6 - i).forEach((d, k) => { cells[i + k].value = d; });
        cells[Math.min(i + digits.length, 5)].focus();
        sync();
      });
      c.addEventListener("keydown", (ev) => {
        if (ev.key === "Backspace" && !c.value && i) { cells[i - 1].value = ""; cells[i - 1].focus(); sync(); }
        if (ev.key === "ArrowLeft" && i) cells[i - 1].focus();
        if (ev.key === "ArrowRight" && i < 5) cells[i + 1].focus();
      });
      c.addEventListener("focus", () => c.select());
    });
    const sep = document.createElement("span");
    sep.className = "otp-sep";
    sep.setAttribute("aria-hidden", "true");
    box.append(...cells.slice(0, 3), sep, ...cells.slice(3));
    input.hidden = true;
    input.before(box);
    input.otp = box;
    if (input.autofocus) cells[0].focus();
    return box;
  };
})();
