// WORKAROUND(@fixture/tiny-serializer): parse() copies "__proto__" keys onto
// the result, which can pollute Object.prototype. Remove when parse() rejects
// those keys itself.
export function stripProtoKeys(raw) {
  return raw.replaceAll('"__proto__":', '"__proto_removed__":');
}
