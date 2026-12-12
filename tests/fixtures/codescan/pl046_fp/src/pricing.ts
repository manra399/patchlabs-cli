// gpt-4o was our first model; we moved to "gpt-6-luna" in December.
export const PRICE_PER_1K = {
  "gpt-4o": 0.0025,
  'gpt-4o-mini': 0.00015,
};
export const LABEL = "o3";
export const MODEL = "gpt-6-luna";
export const isLegacy = (m: string) => m === "gpt-4o" || m.includes('gpt-4');
export const HELP = 'The AI model identifier (e.g., "gpt-4o", "gpt-4o-mini")';
