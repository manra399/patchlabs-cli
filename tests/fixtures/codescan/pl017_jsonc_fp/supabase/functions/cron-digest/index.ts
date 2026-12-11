import { withSupabase } from "@supabase/server";

export default {
  fetch: withSupabase({ auth: "secret" }, async (_req, ctx) => {
    await ctx.supabaseAdmin.rpc("send_digest");
    return new Response("ok");
  }),
};
