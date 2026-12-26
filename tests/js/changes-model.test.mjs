import test from "node:test";
import assert from "node:assert/strict";
import {changeRows, matchingRows} from "../../cockpit/src/changes-model.js";

const log = {
  events: [
    {
      id: "a",
      time: "2026-12-26T10:00:00Z",
      users: ["ada", "bob"],
      via: "cockpit",
      action: "zfs-rollback",
    },
    {
      id: "b",
      time: "2026-12-26T12:00:00.5Z",
      users: ["ada"],
      via: "cockpit",
      action: "services-set",
      target: "vaultwarden off",
      outcome: "done",
    },
    {id: "c", time: "2026-12-26T09:00:00Z", via: "nas-update-apply.service", action: "x"},
  ],
  authentik: {
    events: [
      {
        time: "2026-12-26T11:00:00.123456+00:00",
        user: "ada",
        action: "model_updated",
        target: "user bob",
      },
    ],
  },
};

test("the changes of the NAS and of Authentik form one list, the newest first", () => {
  const rows = changeRows(log);
  assert.deepEqual(
    rows.map((row) => row.who),
    [
      "ada (Cockpit)",
      "ada (Authentik)",
      "ada or bob (Cockpit)",
      "The NAS (nas-update-apply.service)",
    ],
  );
  assert.deepEqual(rows[2].outcome, ["neutral", "Not finished"]);
  assert.equal(rows[2].what, "zfs-rollback");
});

test("the search covers the person, the change and its target", () => {
  const rows = changeRows(log);
  assert.equal(matchingRows(rows, "VAULT").length, 1);
  assert.equal(matchingRows(rows, "bob").length, 2);
  assert.equal(matchingRows(rows, " ").length, 4);
});
