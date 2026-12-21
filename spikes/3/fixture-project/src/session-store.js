import { parse, stringify } from "@fixture/tiny-serializer";
import { reviveDates } from "./revive-dates.js";
import { stripProtoKeys } from "./workarounds/strip-proto.js";

const sessions = new Map();

export function saveSession(id, session) {
  sessions.set(id, stringify(session));
}

export function loadSession(id) {
  const raw = sessions.get(id);
  if (raw === undefined) {
    return null;
  }
  return parse(stripProtoKeys(raw), reviveDates);
}
