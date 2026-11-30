// 감시 알림 시험. 실제 텔레그램·R2 없이 check() 만 돌린다: node ops/worker/test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Workers 전용 모듈은 node 에 없어 빈 클래스로 바꿔 읽는다.
const src = readFileSync(new URL("./index.js", import.meta.url), "utf8")
  .replace('import { DurableObject } from "cloudflare:workers";', "class DurableObject {}");
const { check } = await import(`data:text/javascript,${encodeURIComponent(src)}`);

let state = null;
let up = true;
let now = Date.parse("2026-01-01T00:00:00Z");
const sent = [];
Date.now = () => now;
globalThis.fetch = async (url, init) => {
  if (url.includes("telegram")) sent.push(JSON.parse(init.body).text);
  return new Response(url === "h" && up ? "ok" : "no", { status: url === "h" && !up ? 502 : 200 });
};
const env = {
  HEALTH_URL: "h",
  REPEAT_HOURS: "2",
  BACKUPS: {
    get: async () => state && { json: async () => JSON.parse(state) },
    put: async (_k, v) => (state = v),
    list: async () => ({ objects: [{ key: "html-hub-x", uploaded: new Date(now), size: 1 }] }),
  },
};
const step = async (minutes) => {
  now += minutes * 60000;
  const before = sent.length;
  await check(env);
  return sent.slice(before);
};

assert.equal((await step(0)).length, 0);
up = false;
assert.equal((await step(5)).length, 0, "한 번 실패는 알리지 않는다");
assert.match((await step(5))[0], /SSH/, "두 번째 실패에 해제 방법과 함께 알린다");
assert.equal((await step(115)).length, 0, "2시간 전에는 다시 알리지 않는다");
assert.equal((await step(5)).length, 1, "2시간이 지나면 다시 알린다");
assert.equal((await step(5)).length, 0);
up = true;
assert.match((await step(5))[0], /회복/);
assert.equal((await step(5)).length, 0);
up = false;
await step(5);
assert.equal((await step(5)).length, 1, "회복 뒤 새 장애는 다시 두 번째에 알린다");
console.log("ok");
