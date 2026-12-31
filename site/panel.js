// Mirrors the data-flow rule: sending is blocked once both kinds of data are in the session.
const panel = document.getElementById("panel");
const outcome = panel.querySelector(".outcome");
const reasons = {
  none: "This session has not read anything risky.",
  untrusted: "The document may be hostile, but the session holds no private data to leak.",
  private: "The session holds private data, but has read nothing an attacker could have written.",
};

panel.addEventListener("click", (event) => {
  const lever = event.target.closest("[data-lever]");
  if (!lever) return;
  const on = lever.getAttribute("aria-pressed") !== "true";
  lever.setAttribute("aria-pressed", String(on));
  panel.dataset[lever.dataset.lever] = String(on);

  const untrusted = panel.dataset.untrusted === "true";
  const priv = panel.dataset.private === "true";
  const blocked = untrusted && priv;
  outcome.querySelector("strong").textContent = `send_email is ${blocked ? "blocked" : "allowed"}.`;
  outcome.querySelector("span").textContent = blocked
    ? "This session has touched untrusted content and private data, so nothing can be sent out."
    : reasons[untrusted ? "untrusted" : priv ? "private" : "none"];
});
