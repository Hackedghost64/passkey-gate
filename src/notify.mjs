import { sendWebPush } from "./webpush.mjs";

/**
 * Send push notifications to the user's phone via:
 *   1. Built-in PWA Web Push (VAPID, works directly with the installed Passkey Gate phone app)
 *   2. Optional ntfy topic
 *   3. Optional Telegram bot
 */
export async function sendPhonePing(
  config,
  { title, message, url, tag = "passkey-gate", priority = "high", tags = "key", store = null }
) {
  const results = [];

  if (store) {
    const subs = store.listPushSubscriptions();
    const vapidKeys = store.getVapidKeys();
    for (const sub of subs) {
      try {
        const res = await sendWebPush(sub, vapidKeys, {
          title,
          body: message,
          url: url || "/",
          tag,
        });
        if (res.gone) {
          store.removePushSubscription(sub.endpoint);
        }
        results.push({ channel: "webpush", ok: res.ok, status: res.status });
      } catch (err) {
        results.push({ channel: "webpush", ok: false, error: err.message });
      }
    }
  }

  if (config.ntfyUrl) {
    const headers = {
      Title: title,
      Priority: priority,
      Tags: tags,
    };
    if (config.ntfyToken) {
      headers.Authorization = `Bearer ${config.ntfyToken}`;
    }
    if (url) {
      headers.Click = url;
      headers.Actions = `view, Approve with Passkey, ${url}, clear=true`;
    }

    try {
      const res = await fetch(config.ntfyUrl, {
        method: "POST",
        headers,
        body: message,
      });
      results.push({ channel: "ntfy", ok: res.ok, status: res.status });
    } catch (err) {
      results.push({ channel: "ntfy", ok: false, error: err.message });
    }
  }

  if (config.telegramBotToken && config.telegramChatId) {
    const endpoint = `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`;
    const payload = {
      chat_id: config.telegramChatId,
      text: `${title}\n\n${message}`,
      disable_web_page_preview: true,
    };
    if (url) {
      payload.reply_markup = {
        inline_keyboard: [[{ text: "Verify with Passkey", url }]],
      };
    }

    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      results.push({ channel: "telegram", ok: res.ok, status: res.status });
    } catch (err) {
      results.push({ channel: "telegram", ok: false, error: err.message });
    }
  }

  return results;
}
