self.addEventListener("install", (event) => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let data = { title: "PC Passkey Gate", body: "Approval requested", url: "/" };
  try {
    if (event.data) {
      data = { ...data, ...event.data.json() };
    }
  } catch {
    if (event.data) data.body = event.data.text();
  }

  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: "/icon.svg",
      badge: "/icon.svg",
      tag: data.tag || "passkey-gate",
      renotify: true,
      requireInteraction: true,
      actions: data.url && data.url.includes("/approve/")
        ? [
            { action: "approve", title: "Approve (Passkey)" },
            { action: "deny", title: "Deny" },
          ]
        : [],
      data: { url: data.url || "/" },
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = event.notification.data?.url || "/";

  if (event.action === "deny" && targetUrl.includes("/approve/")) {
    const id = targetUrl.split("/approve/")[1]?.split("?")[0];
    if (id) {
      event.waitUntil(
        fetch("/api/request/" + encodeURIComponent(id) + "/deny", {
          method: "POST",
        }).catch(() => {})
      );
      return;
    }
  }

  const openUrl =
    targetUrl.includes("/approve/") && !targetUrl.includes("auto=")
      ? targetUrl + (targetUrl.includes("?") ? "&" : "?") + "auto=1"
      : targetUrl;

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client) {
          client.navigate(openUrl);
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(openUrl);
      }
    })
  );
});
