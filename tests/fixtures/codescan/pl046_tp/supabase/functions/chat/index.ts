import OpenAI from "npm:openai";
const client = new OpenAI({ apiKey: Deno.env.get("OPENAI_API_KEY") });
Deno.serve(async (req) => {
  const { messages } = await req.json();
  const r = await client.chat.completions.create({
    model: "gpt-5-mini",
    messages,
  });
  return Response.json(r.choices[0].message);
});
