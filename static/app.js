const telegram = window.Telegram?.WebApp;
const initData = telegram?.initData || "";
const message = document.querySelector("#message");
const prizes = document.querySelector("#prizes");
const adminPanel = document.querySelector("#admin");
const passwordInput = document.querySelector("#admin-password");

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

async function loadPrizes() {
  if (!initData) {
    message.textContent = "Откройте приложение через Telegram-бота.";
    return;
  }
  try {
    const response = await fetch("/api/prizes", { headers: headers() });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Не удалось загрузить призы.");
    prizes.replaceChildren();
    if (!data.prizes.length) {
      message.textContent = "Пока нет доступных призов.";
      return;
    }
    message.textContent = "";
    for (const prize of data.prizes) {
      const card = document.createElement("article");
      const title = document.createElement("p");
      title.textContent = prize.status === "available"
        ? `Приз доступен до ${new Date(prize.expires_at).toLocaleString("ru-RU")}`
        : "Время получения этого приза истекло.";
      card.append(title);
      if (prize.voucher_url) {
        const link = document.createElement("a");
        link.href = prize.voucher_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "Открыть ссылку на приз";
        card.append(link);
      }
      prizes.append(card);
    }
  } catch (error) {
    showError(error);
  }
}

async function loadAdminPrizes() {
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

document.querySelector("#admin-toggle").addEventListener("click", async () => {
  adminPanel.classList.toggle("hidden");
  if (!adminPanel.classList.contains("hidden") && passwordInput.value) {
    try {
      await loadAdminPrizes();
    } catch (error) {
      showError(error);
    }
  }
});

passwordInput.addEventListener("change", async () => {
  if (!passwordInput.value) return;
  try {
    await loadAdminPrizes();
  } catch (error) {
    showError(error);
  }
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

loadPrizes();
