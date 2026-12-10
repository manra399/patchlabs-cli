const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;
export const supabaseAdmin = createClient(process.env.SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY);
