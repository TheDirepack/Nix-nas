import assert from "node:assert/strict";
import test from "node:test";
import {overviewRefresh} from "../../cockpit/src/lib/overview-refresh.js";

function harness() {
  const requests = [];
  const observations = [];
  const refresh = overviewRefresh(
    () => {
      const request = {};
      request.promise = new Promise((resolve, reject) => Object.assign(request, {resolve, reject}));
      requests.push(request);
      return request.promise;
    },
    {
      loading: (value) => observations.push(["loading", value]),
      receive: (data) => observations.push(["data", data]),
      fail: (reason) => observations.push(["error", reason.message]),
    },
  );
  return {requests, observations, refresh};
}

test("concurrent manual refreshes share a request", async () => {
  const {requests, observations, refresh} = harness();
  const first = refresh();
  assert.equal(refresh(), first);
  await Promise.resolve();
  assert.equal(requests.length, 1);
  requests[0].resolve("current");
  await first;
  assert.deepEqual(observations, [
    ["loading", true],
    ["data", "current"],
    ["loading", false],
  ]);
});

test("a mutation queues one new read and discards the older result", async () => {
  const {requests, observations, refresh} = harness();
  const first = refresh();
  await Promise.resolve();
  assert.equal(refresh(true), first);
  assert.equal(refresh(true), first);
  requests[0].resolve("obsolete");
  await Promise.resolve();
  assert.equal(requests.length, 2);
  requests[1].resolve("current");
  await first;
  assert.deepEqual(observations, [
    ["loading", true],
    ["data", "current"],
    ["loading", false],
  ]);
});

test("failed refresh retains the last snapshot and permits another request", async () => {
  const {requests, observations, refresh} = harness();
  const initial = refresh();
  await Promise.resolve();
  requests[0].resolve("initial");
  await initial;
  const failed = refresh(true);
  await Promise.resolve();
  requests[1].reject(new Error("disconnected"));
  await failed;
  const retry = refresh();
  await Promise.resolve();
  requests[2].resolve("recovered");
  await retry;
  assert.deepEqual(
    observations.filter(([key]) => key !== "loading"),
    [
      ["data", "initial"],
      ["error", "disconnected"],
      ["data", "recovered"],
    ],
  );
});

test("a mutation just after an overview response can still start a fresh read", async () => {
  const {requests, refresh} = harness();
  const first = refresh();
  await Promise.resolve();
  requests[0].resolve("before the mutation");
  await Promise.resolve();
  const next = refresh(true);
  assert.notEqual(next, first);
  await Promise.resolve();
  requests[1].resolve("after the mutation");
  await next;
});
