import { createServerFn } from "@tanstack/react-start";
export const listUsers = createServerFn({ method: "GET" }).handler(async () => {
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
});
