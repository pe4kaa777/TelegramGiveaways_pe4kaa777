const telegram = window.Telegram?.WebApp;
const initData = telegram?.initData || "";
const message = document.querySelector("#message");
const passwordInput = document.querySelector("#admin-password");
const adminContent = document.querySelector("#admin-content");

if (telegram) {
  telegram.ready();
  telegram.expand();
}

function headers(withPassword = false) {
  const result = { "X-Telegram-Init-Data": initData };
  if (withPassword) result["X-Admin-Password"] = passwordInput.value;
  return result;
}

function showError(error) {
  message.textContent = error.message || "Не удалось выполнить запрос.";
}

function formatProofDuration(seconds) {
  let remaining = Number(seconds);
  const parts = [];
  for (const [unitSeconds, suffix] of [
    [86400, "д"],
    [3600, "ч"],
    [60, "м"],
    [1, "с"],
  ]) {
    const amount = Math.floor(remaining / unitSeconds);
    if (amount) {
      parts.push(`${amount}${suffix}`);
      remaining %= unitSeconds;
    }
  }
  return parts.join(" ") || "0с";
}

async function loadAdminPrizes() {
  if (!initData) {
    throw new Error("Откройте админ-панель командой /admin в Telegram-боте.");
  }
  const response = await fetch("/api/admin/prizes", { headers: headers(true) });
  const data = await response.json();
  if (!response.ok) throw new Error(data.detail || "Не удалось загрузить список.");
  const container = document.querySelector("#admin-prizes");
  container.replaceChildren();
  for (const prize of data.prizes) {
    const row = document.createElement("article");
    const description = document.createElement("p");
    const recipient = prize.telegram_id
      ? `ID ${prize.telegram_id}`
      : `@${prize.username} (ещё не привязан)`;
    description.textContent =
      `#${prize.id} · ${recipient} · до ${new Date(prize.expires_at).toLocaleString("ru-RU")}` +
      ` · видео: ${formatProofDuration(prize.proof_duration_seconds)}` +
      (prize.first_delivered_at
        ? ` · впервые выдан ${new Date(prize.first_delivered_at).toLocaleString("ru-RU")}`
        : "");
    const link = document.createElement("a");
    link.href = prize.voucher_url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "Ссылка";
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "Удалить";
    remove.addEventListener("click", async () => {
      try {
        const result = await fetch(`/api/admin/prizes/${prize.id}`, {
          method: "DELETE",
          headers: headers(true),
        });
        if (!result.ok) {
          const error = await result.json();
          throw new Error(error.detail || "Не удалось удалить приз.");
        }
        await loadAdminPrizes();
      } catch (error) {
        showError(error);
      }
    });
    row.append(description, link, remove);
    container.append(row);
  }
}

async function login() {
  try {
    await loadAdminPrizes();
    adminContent.classList.remove("hidden");
    message.textContent = "Вход выполнен.";
  } catch (error) {
    showError(error);
  }
}

document.querySelector("#login-button").addEventListener("click", login);
passwordInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") login();
});

document.querySelector("#prize-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const localExpiry = document.querySelector("#expires-at").value;
  try {
    const response = await fetch("/api/admin/prizes", {
      method: "POST",
      headers: { ...headers(true), "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier_type: document.querySelector("#identifier-type").value,
        identifier: document.querySelector("#identifier").value.trim(),
        voucher_url: document.querySelector("#voucher-url").value.trim(),
        expires_at: new Date(localExpiry).toISOString(),
        proof_duration: document.querySelector("#proof-duration").value.trim(),
      }),
    });
    const data = response.status === 204 ? {} : await response.json();
    if (!response.ok) throw new Error(data.detail || "Не удалось назначить приз.");
    event.target.reset();
    message.textContent = "Приз назначен.";
    await loadAdminPrizes();
  } catch (error) {
    showError(error);
  }
});
