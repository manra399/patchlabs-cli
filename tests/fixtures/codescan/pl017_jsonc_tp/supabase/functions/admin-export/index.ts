import { withSupabase } from "@supabase/server";

export default {
  fetch: withSupabase({ auth: ["publishable", "secret"] }, async (req, ctx) => {
    const { user_id } = await req.json();
    const { data } = await ctx.supabaseAdmin.from("profiles").select("*").eq("id", user_id);
    return Response.json(data);
  }),
};
