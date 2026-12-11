import { withSupabase } from "@supabase/server";

export default {
  fetch: withSupabase({ auth: "user" }, async (_req, ctx) => {
    const { data } = await ctx.supabaseAdmin.from("profiles").select("*").eq("id", ctx.userClaims?.sub);
    return Response.json(data);
  }),
};
