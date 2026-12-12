import { generateText } from "ai";
import { createOpenRouter } from "@openrouter/ai-sdk-provider";
const openrouter = createOpenRouter({ apiKey: import.meta.env.VITE_OR_KEY });
const MODEL_NAME = "openai/gpt-4o";
export const summarise = (prompt: string) => generateText({ model: openrouter(MODEL_NAME), prompt });
