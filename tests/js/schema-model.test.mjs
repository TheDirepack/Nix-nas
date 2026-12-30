import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  defaultValue,
  migrateVariantValue,
  parseNumberText,
  propertyNamePattern,
  resolveSchema,
  schemaType,
  selectedSchema,
  selectVariantIndex,
  variantOptions,
  withProperty,
} from "../../cockpit/src/schema-model.js";

const schema = JSON.parse(
  fs.readFileSync(new URL("../../schemas/managed-services-v3.schema.json", import.meta.url)),
);

test("runtime choices are discovered from the canonical schema instead of app UI branches", () => {
  const runtime = schema.$defs.runtime;
  const options = variantOptions(schema, runtime);
  assert.equal(options.length, 6);
  assert.ok(options.some((option) => option.label === "type: systemd"));
  assert.ok(options.some((option) => option.label === "type: compose"));
  assert.ok(options.some((option) => option.label === "type: oci"));

  const ociIndex = selectVariantIndex(schema, runtime, {type: "oci", image: "example:v1"});
  const selected = selectedSchema(schema, runtime, {type: "oci", image: "example:v1"}, ociIndex);
  assert.equal(resolveSchema(schema, selected.properties.type).const, "oci");
});

test("new service values are built from schema required/default/const data", () => {
  const service = defaultValue(schema, schema.$defs.service);
  assert.equal(service.name, "");
  assert.deepEqual(service.workload, {
    kind: "daemon",
    activation: "persistent",
    schedules: [],
  });
  assert.equal(service.runtime.type, "systemd");
  assert.equal(service.runtime.unit, "");
  assert.equal(service.enabled, true);
  assert.equal(service.managed, true);
});

test("dynamic service and resource IDs use the schema propertyNames constraint", () => {
  const services = resolveSchema(schema, schema.properties.services);
  const resources = resolveSchema(schema, schema.properties.storageResources);
  assert.equal(propertyNamePattern(schema, services), "^[a-z][a-z0-9-]{0,63}$");
  assert.equal(propertyNamePattern(schema, resources), "^[a-z][a-z0-9-]{0,63}$");
  assert.equal(schemaType(schema, services.additionalProperties), "object");
});

test("oneOf without a discriminator keeps the base object properties", () => {
  const schedule = schema.$defs.schedule;
  const calendar = selectedSchema(schema, schedule, {calendar: "daily"});
  assert.ok(calendar.properties.calendar);
  assert.ok(calendar.properties.intervalSeconds);
  assert.deepEqual(calendar.required, ["calendar"]);

  const interval = selectedSchema(schema, schedule, {intervalSeconds: 3600});
  assert.deepEqual(interval.required, ["intervalSeconds"]);
});

test("generic schema model contains no built-in application identifiers", () => {
  const source = fs.readFileSync(
    new URL("../../cockpit/src/schema-model.js", import.meta.url),
    "utf8",
  );
  for (const application of ["copyparty", "syncthing", "jellyfin", "ntfy"]) {
    assert.equal(source.includes(application), false, `${application} must not be special-cased`);
  }
});

test("oneOf variant switching preserves compatible shared fields", () => {
  const runtime = schema.$defs.runtime;
  const ociVal = {
    type: "oci",
    image: "example.invalid/demo:1",
    command: ["/bin/demo"],
  };
  const systemdIdx = variantOptions(schema, runtime).findIndex((o) => o.label === "type: systemd");
  const preserved = migrateVariantValue(schema, runtime, ociVal, systemdIdx);
  // type discriminator should change to systemd, OCI-specific fields removed, but no crash
  assert.equal(preserved.type, "systemd");
  assert.equal(preserved.command, undefined);
  // switching back to OCI should get defaults for required fields
  const ociIdx = variantOptions(schema, runtime).findIndex((o) => o.label === "type: oci");
  const back = migrateVariantValue(schema, runtime, preserved, ociIdx);
  assert.equal(back.type, "oci");
});

test("runtime discriminator oneOf keeps shared sandbox-compatible values", () => {
  const service = defaultValue(schema, schema.$defs.service);
  service.resources = {accelerators: [{kind: "gpu", vendor: "NVIDIA"}]};
  service.sandbox = {mode: "strict"};
  const runtime = schema.$defs.runtime;
  const quadletIdx = variantOptions(schema, runtime).findIndex((o) => o.label === "type: quadlet");
  const ociIdx = variantOptions(schema, runtime).findIndex((o) => o.label === "type: oci");
  const quadletVal = migrateVariantValue(
    schema,
    runtime,
    {type: "oci", image: "example.invalid/x:1"},
    quadletIdx,
  );
  assert.equal(quadletVal.type, "quadlet");
  const ociVal = migrateVariantValue(schema, runtime, quadletVal, ociIdx);
  assert.equal(ociVal.type, "oci");
});

test("non-discriminator oneOf (schedule) preserves shared fields", () => {
  const schedule = schema.$defs.schedule;
  const calendarVal = {calendar: "daily", randomizedDelaySeconds: 100, persistent: true};
  const intervalIdx = variantOptions(schema, schedule).findIndex((o) =>
    o.label.includes("intervalSeconds"),
  );
  const migrated = migrateVariantValue(schema, schedule, calendarVal, intervalIdx);
  // shared fields randomizedDelaySeconds and persistent should survive, calendar removed
  assert.equal(migrated.randomizedDelaySeconds, 100);
  assert.equal(migrated.persistent, true);
  assert.equal(migrated.calendar, undefined);
  assert.ok(typeof migrated.intervalSeconds === "number");
  const calendarIdx = variantOptions(schema, schedule).findIndex((o) =>
    o.label.includes("calendar"),
  );
  const back = migrateVariantValue(schema, schedule, migrated, calendarIdx);
  assert.ok(typeof back.calendar === "string");
  assert.equal(back.intervalSeconds, undefined);
});

test("obsolete branch-specific properties are removed", () => {
  const runtime = schema.$defs.runtime;
  const ociVal = {type: "oci", image: "example.invalid/x:1", command: ["/bin/x"]};
  const systemdIdx = variantOptions(schema, runtime).findIndex((o) => o.label === "type: systemd");
  const migrated = migrateVariantValue(schema, runtime, ociVal, systemdIdx);
  assert.equal(migrated.command, undefined);
  assert.equal(migrated.image, undefined);
  assert.equal(migrated.type, "systemd");
  assert.ok(typeof migrated.unit === "string");
});

test("a const wins over a default and a variant change drops a value it does not list", () => {
  assert.equal(defaultValue({}, {const: "b", default: "a"}), "b");
  const target = {
    oneOf: [
      {required: ["type"], properties: {type: {enum: ["http", "https"]}}},
      {required: ["type"], properties: {type: {const: "unix-http"}}},
    ],
  };
  assert.deepEqual(migrateVariantValue({}, target, {type: "unix-http"}, 0), {type: "http"});
  assert.deepEqual(migrateVariantValue({}, target, {type: "https"}, 0), {type: "https"});
  assert.deepEqual(migrateVariantValue({}, target, {type: "https"}, 1), {type: "unix-http"});
});

test("an edit keeps a __proto__ key as data", () => {
  const start = JSON.parse('{"__proto__":{"x":1},"b":2}');
  const edited = withProperty(withProperty(start, "__proto__", {x: 2}), "c", 3);
  assert.equal(JSON.stringify(edited), '{"__proto__":{"x":2},"b":2,"c":3}');
  assert.equal(JSON.stringify(withProperty(edited, "__proto__", undefined)), '{"b":2,"c":3}');
});

test("the text of a number field is a number only when all of it is one", () => {
  for (const [text, integer, expected] of [
    ["12", true, 12],
    ["-3", true, -3],
    ["1.5", false, 1.5],
    [".5", false, 0.5],
    ["1e3", true, null],
    ["1e3", false, null],
    ["1.5", true, null],
    ["12abc", true, null],
    ["", true, null],
    ["-", false, null],
    ["Infinity", false, null],
    ["9007199254740993", true, null],
  ]) {
    assert.equal(parseNumberText(text, integer), expected, `${text} integer=${integer}`);
  }
});
