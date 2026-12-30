import test from "node:test";
import assert from "node:assert/strict";
import * as apiModule from "../../cockpit/src/api.js";
import {
  api,
  apiInput,
  managedServicesDocument,
  parseJsonOutput,
  replaceManagedServicesDocument,
  replaceManagedServicesJsonDocument,
  reviewManagedServicesDocument,
  setManagedServiceMode,
  updateManagedService,
  splitManagedServices,
} from "../../cockpit/src/api.js";

test("api uses only the fixed privileged Cockpit backend", async () => {
  const calls = [];
  const spawn = (command, options) => {
    calls.push({command, options});
    return Promise.resolve('{"ok":true}');
  };
  assert.deepEqual(await api(["overview"], spawn), {ok: true});
  assert.deepEqual(calls, [
    {
      command: ["nas-cockpit-api", "overview"],
      options: {superuser: "require", err: "message"},
    },
  ]);
});

test("a request carries the ID of its sign-in, and works without one", async (context) => {
  const environments = [];
  const spawn = (_command, options) => {
    environments.push(options.environ);
    return Promise.resolve("{}");
  };
  const id = "0123456789abcdef0123456789abcdef";
  for (const answer of [
    new Response(id),
    new Response("<html>"),
    new Response(id, {status: 403}),
  ]) {
    context.mock.method(globalThis, "fetch", async () => answer);
    await api(["overview"], spawn);
  }
  assert.deepEqual(environments, [[`NAS_COCKPIT_SIGN_IN=${id}`], undefined, undefined]);
});

test("structured API mutations send JSON only over stdin", async () => {
  const calls = [];
  const spawn = (command, options) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => calls.push(["input", value]);
    calls.push(["spawn", command, options]);
    return process;
  };
  assert.deepEqual(await apiInput(["source-control"], {action: "status"}, spawn), {ok: true});
  assert.deepEqual(calls, [
    ["spawn", ["nas-cockpit-api", "source-control"], {superuser: "require", err: "message"}],
    ["input", JSON.stringify({action: "status"})],
  ]);
  assert.equal(calls[0][1].includes("secret"), false);
});

test("managed services document goes through the Cockpit backend", async () => {
  const calls = [];
  const spawn = (command, options) => {
    calls.push({command, options});
    return Promise.resolve('{"ok":true,"services":[]}');
  };
  await managedServicesDocument(spawn);
  assert.deepEqual(calls, [
    {
      command: ["nas-cockpit-api", "services-document"],
      options: {superuser: "require", err: "message"},
    },
  ]);
});

test("managed services document replacement sends YAML only over stdin with revision CAS", async () => {
  const calls = [];
  const spawn = (command, options) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => calls.push(["input", value]);
    calls.push(["spawn", command, options]);
    return process;
  };
  const yaml = "schemaVersion: 3\nservices: {}\n";
  assert.deepEqual(await replaceManagedServicesDocument(yaml, "a".repeat(64), "photos", spawn), {
    ok: true,
  });
  assert.deepEqual(calls, [
    ["spawn", ["nas-cockpit-api", "services-replace"], {superuser: "require", err: "message"}],
    ["input", JSON.stringify({revision: "a".repeat(64), yaml, application: "photos"})],
  ]);
  assert.throws(
    () => replaceManagedServicesDocument("", "a".repeat(64), "photos", spawn),
    /must not be empty/,
  );
  for (const application of ["../photos", "Photos", "", undefined]) {
    assert.throws(
      () => replaceManagedServicesDocument(yaml, "a".repeat(64), application, spawn),
      /application file name/,
    );
  }
});

test("schema editor replacement sends only the JSON document over stdin with revision CAS", async () => {
  const calls = [];
  const spawn = (command, options) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => calls.push(["input", value]);
    calls.push(["spawn", command, options]);
    return process;
  };
  const document = {schemaVersion: 3, services: {}};
  assert.deepEqual(
    await replaceManagedServicesJsonDocument(document, "b".repeat(64), null, spawn),
    {
      ok: true,
    },
  );
  assert.deepEqual(calls, [
    ["spawn", ["nas-cockpit-api", "services-replace"], {superuser: "require", err: "message"}],
    ["input", JSON.stringify({revision: "b".repeat(64), document})],
  ]);
  assert.throws(
    () => replaceManagedServicesJsonDocument([], "b".repeat(64), null, spawn),
    /must be an object/,
  );
});

test("a review sends the unsaved content and never the replace command", async () => {
  for (const [content, sent] of [
    ["services: {}\n", {yaml: "services: {}\n"}],
    [{services: {}}, {document: {services: {}}}],
  ]) {
    const calls = [];
    const spawn = (argv) => {
      const process = Promise.resolve('{"ok":true,"review":[]}');
      process.input = (value) => calls.push(value);
      calls.push(argv);
      return process;
    };
    await reviewManagedServicesDocument(content, "a".repeat(64), "photos", spawn);
    assert.deepEqual(calls, [
      ["nas-cockpit-api", "services-review"],
      JSON.stringify({revision: "a".repeat(64), ...sent, application: "photos"}),
    ]);
  }
});

test("managed service mode validates identifiers and fixed modes before spawning", async () => {
  const calls = [];
  const spawn = (command) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => calls.push(["input", value]);
    calls.push(["spawn", command]);
    return process;
  };
  await setManagedServiceMode("jellyfin", "on-demand", spawn);
  assert.deepEqual(calls, [
    ["spawn", ["nas-cockpit-api", "services-set"]],
    ["input", JSON.stringify({service: "jellyfin", mode: "on-demand"})],
  ]);
  assert.throws(
    () => setManagedServiceMode("../escape", "always", spawn),
    /Invalid Managed Services/,
  );
  assert.throws(
    () => setManagedServiceMode("jellyfin", "secret", spawn),
    /Invalid Managed Services/,
  );
});

test("an update names its application and its extent over stdin", async () => {
  const sent = [];
  const spawn = (command) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => sent.push(command.join(" "), value);
    return process;
  };
  await updateManagedService("photos", false, spawn);
  await updateManagedService("photos", true, spawn);
  assert.deepEqual(sent, [
    "nas-cockpit-api services-update",
    JSON.stringify({service: "photos", mode: "compatible"}),
    "nas-cockpit-api services-update",
    JSON.stringify({service: "photos", mode: "major"}),
  ]);
  assert.throws(() => updateManagedService("--major", false, spawn), /Invalid Managed Services/);
});

test("hostile structured values never become Cockpit command arguments", async () => {
  const calls = [];
  const spawn = (command, options) => {
    const process = Promise.resolve('{"ok":true}');
    process.input = (value) => calls.push({kind: "input", value});
    calls.push({kind: "spawn", command, options});
    return process;
  };
  const payload = {
    id: "'\";$(touch /tmp/nas-api-pwned);\\\n",
    url: "javascript:alert(1)",
    path: ["<img src=x onerror=alert(1)>", "$(id)"],
    query: {setParams: {__proto__: "polluted"}},
  };
  await apiInput(["source-control"], payload, spawn);
  assert.deepEqual(calls[0].command, ["nas-cockpit-api", "source-control"]);
  assert.equal(
    calls[0].command.some((value) => value.includes("pwned")),
    false,
  );
  assert.equal(calls[1].value, JSON.stringify(payload));
  assert.equal({}.polluted, undefined);
});

test("backend JSON parsing fails closed", () => {
  assert.deepEqual(parseJsonOutput('{"ok":true}'), {ok: true});
  assert.throws(() => parseJsonOutput("not-json"), SyntaxError);
});

const jsonRequests = [
  ["overview", (spawn) => api(["overview"], spawn)],
  ["structured mutation", (spawn) => apiInput(["source-control"], {action: "status"}, spawn)],
  ["managed document", (spawn) => managedServicesDocument(spawn)],
  [
    "YAML replacement",
    (spawn) => replaceManagedServicesDocument("schemaVersion: 3\n", "a".repeat(64), null, spawn),
  ],
  [
    "JSON replacement",
    (spawn) => replaceManagedServicesJsonDocument({schemaVersion: 3}, "b".repeat(64), null, spawn),
  ],
  ["split", (spawn) => splitManagedServices("c".repeat(64), spawn)],
  ["service mode", (spawn) => setManagedServiceMode("jellyfin", "on-demand", spawn)],
];

for (const [name, request] of jsonRequests) {
  for (const output of ["", "not-json", '{"ok":', '{"ok":true}']) {
    test(`${name} parses thenable output inside a native promise: ${JSON.stringify(output)}`, async () => {
      const process = {
        input() {},
        then(fulfilled) {
          return fulfilled(output);
        },
      };
      let result;
      assert.doesNotThrow(() => {
        result = request(() => process);
      }, "JSON decoding must reject the returned promise, not escape a Cockpit callback");
      assert.equal(result instanceof Promise, true);
      if (output === '{"ok":true}') {
        assert.deepEqual(await result, {ok: true});
      } else {
        await assert.rejects(result, SyntaxError);
      }
    });
  }

  test(`${name} preserves the original thenable rejection`, async () => {
    const reason = new Error("privileged process failed");
    const process = {
      input() {},
      then(_fulfilled, rejected) {
        return rejected(reason);
      },
    };
    let result;
    assert.doesNotThrow(() => {
      result = request(() => process);
    });
    assert.equal(result instanceof Promise, true);
    await assert.rejects(result, (error) => error === reason);
  });
}

test("JSON transport still rejects an unavailable Cockpit process API before spawning", async () => {
  await assert.rejects(api(["overview"], null), /Cockpit process API is unavailable/);
});

test("Cockpit exposes no KeePassXC password transport", () => {
  assert.equal("activateSecrets" in apiModule, false);
});
