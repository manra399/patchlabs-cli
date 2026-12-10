const key = import.meta.env.SUPABASE_SERVICE_ROLE_KEY;
export const Note = () => <p>Set SUPABASE_SERVICE_ROLE_KEY on the server, never here.</p>;
console.error("no SUPABASE_SERVICE_ROLE_KEY configured on the server");
const k2 = process.env.SUPABASE_SERVICE_ROLE_KEY;
