import { stringify } from "@fixture/tiny-serializer";

export function cacheKey(parts) {
  return stringify(parts);
}
