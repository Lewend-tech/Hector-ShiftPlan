import { createClient } from "npm:@supabase/supabase-js@2";
import { GoogleAuth } from "npm:google-auth-library@9";

Deno.serve(async (req) => {
  const reply = (data: unknown, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
      }
    });

  if (req.method !== "POST") {
    return reply({ error: "Method not allowed" }, 405);
  }

  const secret = Deno.env.get("PUSH_WEBHOOK_SECRET");
  const incoming = req.headers.get("x-webhook-secret");

  const authorized =
    Boolean(secret) &&
    incoming === secret;

  console.log(JSON.stringify({
    event: "push_auth_diagnostic_v1",
    environment_secret_present: Boolean(secret),
    header_present: Boolean(incoming),
    environment_length: secret?.length ?? 0,
    header_length: incoming?.length ?? 0,
    environment_valid_format:
      /^[0-9a-f]{64}$/.test(secret ?? ""),
    header_valid_format:
      /^[0-9a-f]{64}$/.test(incoming ?? ""),
    secrets_match: authorized
  }));

  if (!authorized) {
    return reply({ error: "Unauthorized" }, 401);
  }

  try {
    const { notification_id } = await req.json();

    if (
      typeof notification_id !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(notification_id)
    ) {
      return reply({ error: "Invalid notification ID" }, 400);
    }

    const supabase = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
      {
        auth: {
          persistSession: false,
          autoRefreshToken: false
        }
      }
    );

    const { data: notification, error: notificationError } =
      await supabase
        .from("notifications")
        .select("id,user_id,category,created_at")
        .eq("id", notification_id)
        .single();

    if (notificationError || !notification) {
      return reply({ error: "Notification not found" }, 404);
    }

    const age = Date.now() -
      new Date(notification.created_at).getTime();

    if (!Number.isFinite(age) || age > 600000 || age < -60000) {
      return reply({ error: "Expired notification" }, 400);
    }

    const { data: allowed, error: permissionError } =
      await supabase.rpc("can_receive_push", {
        p_user_id: notification.user_id
      });

    if (permissionError) {
      return reply({ error: "Permission check failed" }, 500);
    }

    if (allowed !== true) {
      return reply({ error: "Recipient not authorized" }, 403);
    }

    const { data: tokens, error: tokenError } =
      await supabase
        .from("push_tokens")
        .select("id,token")
        .eq("user_id", notification.user_id)
        .eq("platform", "android")
        .eq("active", true);

    if (tokenError) {
      return reply({ error: "Token lookup failed" }, 500);
    }

    if (!tokens?.length) {
      return reply({ success: true, sent: 0 });
    }

    const credentials = JSON.parse(
      Deno.env.get("FIREBASE_SERVICE_ACCOUNT")!
    );

    const auth = new GoogleAuth({
      credentials,
      scopes: [
        "https://www.googleapis.com/auth/firebase.messaging"
      ]
    });

    const client = await auth.getClient();
    const access = await client.getAccessToken();

    if (!access.token) {
      return reply({
        error: "Firebase authentication failed"
      }, 502);
    }

    const endpoint =
      "https://fcm.googleapis.com/v1/projects/" +
      credentials.project_id +
      "/messages:send";

    let sent = 0;
    let failed = 0;

    for (const device of tokens) {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${access.token}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          message: {
            token: device.token,
            notification: {
              title: "Hector Sicherheit GmbH",
              body: "Sie haben eine neue Benachrichtigung."
            },
            android: {
              priority: "HIGH",
              notification: {
                visibility: "PRIVATE",
                tag: notification.id
              }
            }
          }
        })
      });

      if (response.ok) {
        sent++;
      } else {
        failed++;

        const result = await response.json().catch(() => null);

        const unregistered =
          result?.error?.details?.some(
            (detail: { errorCode?: string }) =>
              detail.errorCode === "UNREGISTERED"
          );

        if (unregistered) {
          await supabase
            .from("push_tokens")
            .update({ active: false })
            .eq("id", device.id)
            .eq("token", device.token)
            .eq("user_id", notification.user_id);
        }
      }
    }

    return reply({
      success: failed === 0,
      sent,
      failed
    });

  } catch {
    return reply({ error: "Internal server error" }, 500);
  }
});
