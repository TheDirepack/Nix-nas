import test from "node:test";
import assert from "node:assert/strict";
import {newestOnly, pollWhileVisible} from "../../cockpit/src/lib/poll.js";

function deferred() {
  const calls = [];
  const load = () =>
    new Promise((resolve, reject) => {
      calls.push({resolve, reject});
    });
  const seen = [];
  const reader = newestOnly(load, {
    receive: (value) => seen.push(["received", value]),
    fail: (reason) => seen.push(["failed", reason]),
  });
  return {calls, seen, reader};
}

test("an answer that is older than the shown one is dropped", async () => {
  const {calls, seen, reader} = deferred();
  const slow = reader.refresh();
  const fast = reader.refresh();
  calls[1].resolve("new");
  await fast;
  calls[0].reject("old failure");
  await slow;
  assert.deepEqual(seen, [["received", "new"]]);
});

test("answers that arrive in order are all shown, also under slow polling", async () => {
  const {calls, seen, reader} = deferred();
  const first = reader.refresh();
  const second = reader.refresh();
  calls[0].resolve(1);
  await first;
  calls[1].reject(2);
  await second;
  assert.deepEqual(seen, [
    ["received", 1],
    ["failed", 2],
  ]);
});

test("a dropped reader shows nothing that was still under way", async () => {
  const {calls, seen, reader} = deferred();
  const pending = reader.refresh();
  reader.drop();
  calls[0].resolve("late");
  await pending;
  assert.deepEqual(seen, []);
});

test("polling rests while the page is hidden and catches up when it is shown", () => {
  let tick;
  let visibility;
  let reads = 0;
  const page = {
    hidden: false,
    addEventListener: (_name, handler) => {
      visibility = handler;
    },
    removeEventListener: () => {
      visibility = undefined;
    },
  };
  const timers = {
    setInterval: (handler) => {
      tick = handler;
      return 7;
    },
    clearInterval: (id) => {
      assert.equal(id, 7);
      tick = undefined;
    },
  };
  const stop = pollWhileVisible(() => reads++, 10, page, timers);
  assert.equal(reads, 1);
  page.hidden = true;
  tick();
  visibility();
  assert.equal(reads, 1);
  page.hidden = false;
  visibility();
  tick();
  assert.equal(reads, 3);
  stop();
  assert.equal(tick, undefined);
  assert.equal(visibility, undefined);
});
